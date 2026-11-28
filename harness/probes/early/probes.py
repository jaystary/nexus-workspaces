# Feature: WS2b
"""Automated early-probe definitions, evaluators, and live executors (SPEC.md §§13, 14.1)."""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import http.client
import importlib
import inspect
import json
from pathlib import Path
import re
import shlex
import socket
import ssl
import subprocess
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlencode, urlsplit
import uuid

import yaml

from harness.runner.report import EvidenceEntry
from harness.runner.teardown import ClusterResource, LeakedObject, TeardownAuditResult

REPO_ROOT = Path(__file__).resolve().parents[3]
RING_DEFAULTS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
BOUNDARY_CHART_DIR = REPO_ROOT / "charts" / "boundary"
VCLUSTER_VALUES_CHART_DIR = REPO_ROOT / "charts" / "vcluster-values"
CHART_CI_VALUES_PATH = VCLUSTER_VALUES_CHART_DIR / "ci" / "default-values.yaml"

SEMVER_RE = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
COREFILE_FORWARD_RE = re.compile(r"(?:^|[{\s;])forward(?:\s|$)", re.IGNORECASE)
STREAM_NAME_MAX_LEN = 35
K8S_NAME_MAX_LEN = 63

VCLUSTER_MARKER_LABEL = "vcluster.loft.sh/managed-by"
VCLUSTER_NAMESPACE_LABEL = "vcluster.loft.sh/namespace"
ARGOCD_CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"
APPARMOR_ANNOTATION_PREFIX = "container.apparmor.security.beta.kubernetes.io/"

# Forbidden namespaces for live namespace-sandbox probes (B2 safety guard).
FORBIDDEN_SANDBOX_NAMESPACES: frozenset[str] = frozenset(
    {"default", "kube-system", "kube-public", "kube-node-lease"}
)

# RFC 7517 / RFC 7518 / RFC 8037 private or symmetric JWK fields forbidden in /openid/v1/jwks.
PRIVATE_JWK_FIELDS: frozenset[str] = frozenset({"d", "p", "q", "dp", "dq", "qi", "k", "oth"})
ALLOWED_PUBLIC_JWK_KTYS: frozenset[str] = frozenset({"RSA", "EC", "OKP"})

# Kubernetes Pod Security Standard `restricted` allowlists (SPEC.md §§5.3, 5.5 A8).
RESTRICTED_ALLOWED_VOLUME_TYPES: frozenset[str] = frozenset(
    {
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    }
)
RESTRICTED_ALLOWED_SECCOMP_TYPES: frozenset[str] = frozenset({"RuntimeDefault", "Localhost"})
RESTRICTED_ALLOWED_APPARMOR_TYPES: frozenset[str] = frozenset({"RuntimeDefault", "Localhost"})
RESTRICTED_ALLOWED_SYSCTLS: frozenset[str] = frozenset(
    {
        "kernel.shm_rmid_forced",
        "net.ipv4.ip_local_port_range",
        "net.ipv4.ip_unprivileged_port_start",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.ping_group_range",
        "net.ipv4.ip_local_reserved_ports",
        "net.ipv4.tcp_keepalive_time",
        "net.ipv4.tcp_fin_timeout",
        "net.ipv4.tcp_keepalive_intvl",
        "net.ipv4.tcp_keepalive_probes",
    }
)
RESTRICTED_ALLOWED_SELINUX_TYPES: frozenset[str] = frozenset(
    {"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}
)

# W29 / U20 exact minimal ClusterRole allowlists (SPEC.md §5.6).
U20_ALLOWED_VERBS: frozenset[str] = frozenset({"get", "list", "watch"})
U20_ALLOWED_RESOURCES: frozenset[str] = frozenset(
    {"services", "endpoints", "endpointslices", "runtimeclasses"}
)

# Narrowed patterns indicating an actual commercial/licence-gated failure in vCluster logs (W32/U1).
LICENCE_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"license\s+(?:required|invalid|expired|missing)", re.IGNORECASE),
    re.compile(r"requires\s+(?:a\s+)?vcluster\s+pro\s+license", re.IGNORECASE),
    re.compile(r"pro\s+feature\b.*requires\b.*license", re.IGNORECASE),
    re.compile(r"vcluster\.pro\s+license", re.IGNORECASE),
    re.compile(r"trial\s+expired", re.IGNORECASE),
)

# Namespace-scoped resource kinds audited before/after sandbox runs for owned leak detection.
SANDBOX_AUDIT_KINDS: tuple[tuple[str, str], ...] = (
    ("Pod", "pods"),
    ("StatefulSet", "statefulsets.apps"),
    ("Deployment", "deployments.apps"),
    ("Service", "services"),
    ("PersistentVolumeClaim", "persistentvolumeclaims"),
    ("Secret", "secrets"),
    ("ConfigMap", "configmaps"),
    ("ServiceAccount", "serviceaccounts"),
    ("Role", "roles.rbac.authorization.k8s.io"),
    ("RoleBinding", "rolebindings.rbac.authorization.k8s.io"),
    ("Lease", "leases.coordination.k8s.io"),
)

# Sandbox operational defaults (Vorschlag).
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 240
DEFAULT_SANDBOX_PVC_SIZE = "2Gi"
DEFAULT_U3_PROBE_UID = 65532
DEFAULT_EXTERNAL_DNS_PROBE_HOST = "example.com"


class ProbeScope(str, Enum):
    """Execution environment scope for an early-probe fact."""

    NAMESPACE_SANDBOX = "namespace-sandbox"
    DEV_HOST = "dev-host"


class ProbeProfile(str, Enum):
    """Target profile accepted by the early-probe CLI."""

    NAMESPACE_SANDBOX = "namespace-sandbox"
    DEV_HOST = "dev-host"


class HostRequirement(str, Enum):
    """Structured host-capability deferral classification for live early probes."""

    NEEDS_EKS_CLASS_HOST = "needs_eks_class_host"
    REQUIRES_CLUSTER_ADMIN_HOST = "requires_cluster_admin_host"


class HostClass(str, Enum):
    """Declared host cluster capability class for live DevHostExecutor execution."""

    EKS_DEV_HOST = "eks-dev-host"
    SINGLE_NODE_K3S = "single-node-k3s"
    NAMESPACE_SLOT = "namespace-slot"


VALID_HOST_REQUIREMENTS: frozenset[str] = frozenset(req.value for req in HostRequirement)


@dataclass(frozen=True)
class CommandResult:
    """Result of executing an external CLI subprocess."""

    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class HttpResponse:
    """Result of executing an HTTPS probe request."""

    status: int
    headers: Mapping[str, str]
    body: str
    peer_cert_sans: tuple[str, ...] = ()


CommandRunner = Callable[[Sequence[str], int], CommandResult]
HttpRequester = Callable[[str, str, Mapping[str, str], str | None, str | None], HttpResponse]
PortForwardFactory = Callable[[str], tuple[Any, int]]
KubeconfigHttpsGetter = Callable[[str, int, str, str, Mapping[str, str]], HttpResponse]


@dataclass(frozen=True)
class ProbeResult:
    """Structured empirical outcome for one early-probe fact."""

    fact_id: str
    status: str  # PASS | FAIL | SKIPPED | NOT_RUN
    elapsed_ms: int
    stream_names: tuple[str, ...] = ()
    failure_code: str | None = None
    detail: str = ""
    host_requirement: str | None = None

    def __post_init__(self) -> None:
        if self.status not in {"PASS", "FAIL", "SKIPPED", "NOT_RUN"}:
            raise ValueError(f"invalid probe status {self.status!r}")
        if self.elapsed_ms < 0:
            raise ValueError(f"elapsed_ms must be >= 0, got {self.elapsed_ms}")
        if self.status == "FAIL" and not self.failure_code:
            raise ValueError(f"FAIL result for {self.fact_id} must set failure_code")
        if self.host_requirement is not None and self.host_requirement not in VALID_HOST_REQUIREMENTS:
            raise ValueError(f"invalid host_requirement {self.host_requirement!r}")

    def to_evidence_entry(self) -> EvidenceEntry:
        tags: list[str] = []
        if self.failure_code:
            tags.append(f"[{self.failure_code}]")
        if self.host_requirement:
            tags.append(f"[{self.host_requirement}]")
        prefix = " ".join(tags)
        detail = f"{prefix} {self.detail}".strip() if prefix else self.detail.strip()
        return EvidenceEntry(
            id=self.fact_id,
            status=self.status,
            elapsed_ms=int(self.elapsed_ms),
            stream_names=self.stream_names,
            detail=detail,
        )


@dataclass(frozen=True)
class ProbeSpec:
    """Metadata catalog entry for an early-probe fact (SPEC.md §14.1)."""

    fact_id: str
    title: str
    scope: ProbeScope
    spec_section: str
    skip_reason_sandbox: str
    failure_codes: tuple[str, ...]


def _fail(
    fact_id: str,
    code: str,
    detail: str,
    *,
    elapsed_ms: int,
    stream_names: tuple[str, ...],
) -> ProbeResult:
    return ProbeResult(
        fact_id=fact_id,
        status="FAIL",
        elapsed_ms=max(0, int(elapsed_ms)),
        stream_names=stream_names,
        failure_code=code,
        detail=detail,
    )


def _pass(
    fact_id: str,
    detail: str,
    *,
    elapsed_ms: int,
    stream_names: tuple[str, ...],
) -> ProbeResult:
    return ProbeResult(
        fact_id=fact_id,
        status="PASS",
        elapsed_ms=max(0, int(elapsed_ms)),
        stream_names=stream_names,
        detail=detail,
    )


def _defer(
    fact_id: str,
    requirement: HostRequirement,
    detail: str,
    *,
    elapsed_ms: int,
    stream_names: tuple[str, ...],
) -> ProbeResult:
    return ProbeResult(
        fact_id=fact_id,
        status="SKIPPED",
        elapsed_ms=max(0, int(elapsed_ms)),
        stream_names=stream_names,
        host_requirement=requirement.value,
        detail=detail,
    )


# ---------------------------------------------------------------------------
# Observation dataclasses (no unsafe default-to-pass evidence fields)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class U1Observation:
    """Observed state for U1: vCluster OSS starts at pinned version/digests with zero licence/pro features."""

    vcluster_version: str
    values: Mapping[str, Any]
    control_plane_pod: Mapping[str, Any]
    ready: bool
    boot_elapsed_ms: int
    logs: str
    expected_images: Mapping[str, str]
    stream_name: str = "probe"


@dataclass(frozen=True)
class U2Observation:
    """Observed state for U2: replicas: 0 accepted; sleep/wake timing and state survival verified."""

    scale_down_accepted: bool
    sleeping_replicas_spec: int
    sleeping_ready_pods: int
    sleep_elapsed_ms: int
    scale_up_accepted: bool
    woken_ready_pods: int
    virtual_api_reachable_after_wake: bool
    wake_elapsed_ms: int
    pvc_preserved: bool
    state_survived_wake: bool
    stream_name: str = "probe"


@dataclass(frozen=True)
class U3Observation:
    """Observed state for U3: synced pod marker/namespace labels & anti-spoofing."""

    release_name: str
    synced_pod: Mapping[str, Any]
    expected_virtual_namespace: str
    layer_owned_pods: Sequence[Mapping[str, Any]]
    tampered_virtual_pod_host_labels: Mapping[str, str]
    spoof_attempt_virtual_namespace: str
    stream_name: str = "probe"


@dataclass(frozen=True)
class U4Observation:
    """Observed state for U4: public SA signing keys from /openid/v1/jwks without private fields."""

    http_status: int
    accept_header_sent: str
    jwks_payload: Mapping[str, Any] | None
    read_signing_key_secret: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"
    error_detail: str = ""


@dataclass(frozen=True)
class U5Observation:
    """Observed state for U5: Keycloak >= 26.6 RFC 7523 virtual SA token assertion & cross-Stream denial."""

    keycloak_version: str
    expected_issuer: str
    projected_sa_jwt: str
    own_stream_token_status: int
    own_stream_access_token_present: bool
    cross_stream_token_status: int
    cross_stream_access_token_present: bool
    used_static_client_secret: bool
    used_static_jwks: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U6Observation:
    """Observed state for U6: exported vc-<name>-access and read-only vc-<name>-coredns kubeconfigs."""

    access_secret_name: str
    coredns_secret_name: str
    expected_server_url: str
    access_kubeconfig_yaml: str | None
    coredns_kubeconfig_yaml: str | None
    access_can_list_namespaces: bool
    coredns_can_list_services: bool
    coredns_can_list_endpoints: bool
    coredns_can_create_pods: bool
    coredns_can_get_secrets: bool
    coredns_bound_cluster_role: str | None
    elapsed_ms: int = 0
    stream_name: str = "probe"
    error_detail: str = ""


@dataclass(frozen=True)
class U7Observation:
    """Observed state for U7: control plane & host-side CoreDNS restricted Pod Security audit."""

    control_plane_pod: Mapping[str, Any]
    coredns_pod: Mapping[str, Any] | None
    rewrite_hosts_enabled: bool
    rewrite_hosts_init_container: Mapping[str, Any] | None = None
    api_server_psa_warnings: Sequence[str] = ()
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U8Observation:
    """Observed state for U8: host CNI policies, hostname-scoped CP DNS filter, and zero host SA token."""

    cni_policy_kind: str
    default_deny_present: bool
    cni_dns_policy_present: bool
    std_netpol_allows_cp_host_dns: bool
    cp_api_server_egress_ok: bool
    cp_identity_issuer_dns_ok: bool
    cp_identity_service_matches_pods: bool
    cp_arbitrary_external_dns_blocked: bool
    workload_host_api_blocked: bool
    workload_host_dns_blocked: bool
    workload_identity_service_blocked: bool
    synced_pod_automount_sa_token: bool | None
    synced_pod_host_sa_token_present: bool
    probe_exec_error: str = ""
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U9Observation:
    """Observed state for U9: replicated services and host-side CoreDNS no-forwarder isolation."""

    stream_name: str
    coredns_service_name: str
    uses_kernel: bool
    resolved_services: Mapping[str, bool]
    connected_services: Mapping[str, bool]
    external_dns_blocked: bool
    host_service_dns_blocked: bool
    corefile_text: str
    virtual_admin_edit_blocked_external_dns: bool
    expected_reach_services: Sequence[str] = ()
    elapsed_ms: int = 0


@dataclass(frozen=True)
class U10Observation:
    """Observed state for U10: synced pod placement options & awake idle pool: own scaling to 0 nodes."""

    stream_pool: str
    stream_runtime: str
    expected_node_selector: Mapping[str, str]
    expected_tolerations: Sequence[Mapping[str, Any]]
    expected_runtime_class: str | None
    expected_priority_class: str
    synced_pods: Sequence[Mapping[str, Any]]
    coredns_pod: Mapping[str, Any]
    control_plane_node_selector: Mapping[str, str]
    vcluster_coredns_enabled: bool
    idle_own_pool_node_count: int | None
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U11Observation:
    """Observed state for U11: Argo CD ApplicationSet Matrix of two Git children + templatePatch."""

    applicationset_manifest: Mapping[str, Any]
    rendered_application: Mapping[str, Any]
    expected_stream_name: str
    expected_installation_name: str
    elapsed_ms: int = 0


@dataclass(frozen=True)
class U19Observation:
    """Observed state for U19: narrowed API/DNS ports & control-plane webhook callbacks."""

    workload_to_cp_api_port_ok: bool
    workload_to_cp_non_api_port_blocked: bool
    workload_to_coredns_udp_1053_ok: bool
    workload_to_coredns_tcp_1053_ok: bool
    workload_to_coredns_non_dns_port_blocked: bool
    in_cluster_client_api_call_ok: bool
    cp_to_workload_webhook_callback_ok: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U20Observation:
    """Observed state for U20: minimal syncer ClusterRole & virtual PVC binding against unreadable StorageClass."""

    cluster_role: Mapping[str, Any]
    syncer_can_read_storageclasses: bool
    syncer_can_read_nodes: bool
    syncer_can_read_secrets_clusterwide: bool
    pvc_storage_class_name: str
    pvc_bound: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U22Observation:
    """Observed state for U22: TLSRoute passthrough reaching virtual API with OIDC token preserved."""

    expected_hostname: str
    tlsroute_manifest: Mapping[str, Any]
    tls_passthrough_verified: bool
    oidc_bearer_token_accepted: bool
    invalid_oidc_token_rejected: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U23Observation:
    """Observed state for U23: read-only csi.spiffe.io SVID on synced workloads only + rule A8."""

    expected_spiffe_id: str
    workload_csi_driver: str
    workload_csi_read_only: bool
    workload_svid_uri: str | None
    control_plane_received_svid: bool
    coredns_received_svid: bool
    snapshot_job_received_svid: bool
    other_csi_driver_rejected_by_a8: bool
    writable_spiffe_csi_rejected_by_a8: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


@dataclass(frozen=True)
class U24Observation:
    """Observed state for U24: controller SA & kernel K6 OIDC -> Git API auth without static PAT."""

    status_context_prefix: str
    used_static_pat: bool
    oidc_token_exchange_ok: bool
    check_status_posted: bool
    gate_status_posted: bool
    readback_contexts: Sequence[str]
    kernel_k6_oidc_read_ok: bool
    elapsed_ms: int = 0
    stream_name: str = "probe"


# ---------------------------------------------------------------------------
# Catalog of all early-probe facts (SPEC.md §14.1)
# ---------------------------------------------------------------------------

EARLY_PROBE_SPECS: tuple[ProbeSpec, ...] = (
    ProbeSpec(
        fact_id="U1",
        title="vCluster OSS control plane starts at pinned version/digests with zero licence/pro features",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§4.4, 14.1 (U1)",
        skip_reason_sandbox="",
        failure_codes=(
            "U1_UNPINNED_VERSION",
            "U1_TELEMETRY_ENABLED",
            "U1_COREDNS_ENABLED",
            "U1_FALLBACK_HOST_CLUSTER",
            "U1_PRO_FEATURE_ENABLED",
            "U1_PRO_IMAGE",
            "U1_UNPINNED_IMAGE",
            "U1_DIGEST_MISMATCH",
            "U1_NOT_READY",
            "U1_LICENCE_ERROR",
        ),
    ),
    ProbeSpec(
        fact_id="U2",
        title="vCluster chart accepts replicas: 0; sleep/wake durations and virtual state survival verified",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§4.4, 4.6, 14.1 (U2)",
        skip_reason_sandbox="",
        failure_codes=(
            "U2_SCALE_ZERO_REJECTED",
            "U2_SLEEP_PODS_REMAINING",
            "U2_PVC_LOST",
            "U2_WAKE_FAILED",
            "U2_WAKE_API_UNREACHABLE",
            "U2_STATE_LOST_AFTER_WAKE",
        ),
    ),
    ProbeSpec(
        fact_id="U3",
        title="Synced pods carry marker/namespace labels; layer pods carry neither; tenant cannot spoof",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§4.4, 5.2, 14.1 (U3)",
        skip_reason_sandbox="",
        failure_codes=(
            "U3_MISSING_OR_WRONG_MARKER_LABEL",
            "U3_MISSING_OR_WRONG_NAMESPACE_LABEL",
            "U3_LAYER_POD_CARRIES_SYNCER_LABEL",
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        ),
    ),
    ProbeSpec(
        fact_id="U4",
        title="Virtual API /openid/v1/jwks exposes public SA signing keys only with zero private JWK fields",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§5.7, 14.1 (U4)",
        skip_reason_sandbox="",
        failure_codes=(
            "U4_READ_SIGNING_SECRET",
            "U4_MISSING_ACCEPT_HEADER",
            "U4_JWKS_HTTP_ERROR",
            "U4_EMPTY_JWKS",
            "U4_PRIVATE_KEY_FIELD",
            "U4_INVALID_JWK",
        ),
    ),
    ProbeSpec(
        fact_id="U5",
        title="Keycloak >= 26.6 accepts virtual SA token RFC 7523 assertion and rejects cross-Stream assertion",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§5.7, 14.1 (U5)",
        skip_reason_sandbox="requires standing dev-host Keycloak >= 26.6 identity service and multi-Stream client registration",
        failure_codes=(
            "U5_KEYCLOAK_VERSION_TOO_OLD",
            "U5_STATIC_SECRET_OR_NON_STATIC_JWKS",
            "U5_INVALID_JWT",
            "U5_ISSUER_MISMATCH",
            "U5_OWN_ASSERTION_REJECTED",
            "U5_CROSS_STREAM_ACCEPTED",
        ),
    ),
    ProbeSpec(
        fact_id="U6",
        title="Exported vc-<name>-access and read-only vc-<name>-coredns kubeconfig Secrets work",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§4.4, 14.1 (U6)",
        skip_reason_sandbox="",
        failure_codes=(
            "U6_SECRET_MISSING_OR_INVALID",
            "U6_SERVER_URL_MISMATCH",
            "U6_ACCESS_KUBECONFIG_FAILED",
            "U6_COREDNS_READ_FAILED",
            "U6_COREDNS_OVERPRIVILEGED_ROLE",
            "U6_COREDNS_NOT_READONLY",
        ),
    ),
    ProbeSpec(
        fact_id="U7",
        title="vCluster control plane and host-side CoreDNS run under Pod Security restricted",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§5.3, 5.5, 14.1 (U7)",
        skip_reason_sandbox="",
        failure_codes=(
            "U7_CONTROL_PLANE_PSS_VIOLATION",
            "U7_COREDNS_MISSING",
            "U7_COREDNS_PSS_VIOLATION",
            "U7_REWRITE_HOSTS_UNOBSERVED",
            "U7_REWRITE_HOSTS_PSS_VIOLATION",
            "U7_API_PSA_WARNING",
        ),
    ),
    ProbeSpec(
        fact_id="U8",
        title="Host CNI enforces deny-all, hostname-scoped CP DNS filter, and blocks workload host access/tokens",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§5.2, 5.6, 14.1 (U8)",
        skip_reason_sandbox="requires standing dev-host Cilium CNI with CiliumNetworkPolicy L7 DNS filtering and host API/identity topology",
        failure_codes=(
            "U8_PROBE_EXEC_FAILED",
            "U8_UNSUPPORTED_CNI_POLICY_KIND",
            "U8_DEFAULT_DENY_MISSING",
            "U8_CP_DNS_FILTER_BYPASSED",
            "U8_CP_REQUIRED_EGRESS_FAILED",
            "U8_CP_EXTERNAL_DNS_ALLOWED",
            "U8_WORKLOAD_REACHED_HOST_API",
            "U8_WORKLOAD_REACHED_HOST_DNS",
            "U8_WORKLOAD_REACHED_IDENTITY",
            "U8_HOST_SA_TOKEN_EXPOSED",
        ),
    ),
    ProbeSpec(
        fact_id="U9",
        title="workspace/* services resolve via host-side CoreDNS and no-forwarder Corefile refuses external/host names",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§5.2, 14.1 (U9)",
        skip_reason_sandbox="requires standing dev-host cross-namespace service replication (syncer ClusterRole) and core/offer services",
        failure_codes=(
            "U9_DNS_SERVICE_NAME_INVALID",
            "U9_COREFILE_HAS_FORWARDER",
            "U9_SERVICE_RESOLUTION_FAILED",
            "U9_SERVICE_CONNECT_FAILED",
            "U9_EXTERNAL_OR_HOST_DNS_RESOLVED",
            "U9_VIRTUAL_ADMIN_BYPASSED_DNS",
        ),
    ),
    ProbeSpec(
        fact_id="U10",
        title="Synced pod placement options act on every pod and awake idle pool: own scales to 0 own-pool nodes",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§4.4, 5.4, 14.1 (U10)",
        skip_reason_sandbox="requires standing dev-host multi-pool node selectors, PriorityClasses, RuntimeClasses, and Karpenter own-pool scaling",
        failure_codes=(
            "U10_VCLUSTER_COREDNS_ENABLED",
            "U10_NO_SYNCED_PODS",
            "U10_MISSING_NODE_SELECTOR",
            "U10_MISSING_TOLERATION",
            "U10_WRONG_RUNTIME_CLASS",
            "U10_WRONG_PRIORITY_CLASS",
            "U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL",
            "U10_OWN_POOL_NOT_SCALED_TO_ZERO",
        ),
    ),
    ProbeSpec(
        fact_id="U11",
        title="Argo CD ApplicationSet Matrix of two Git children (pathParamPrefix + templatePatch) renders multi-source Application",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§4.4, 14.1 (U11)",
        skip_reason_sandbox="requires standing dev-host Argo CD ApplicationSet controller and declaration Git repository",
        failure_codes=(
            "U11_GOTEMPLATE_MISCONFIGURED",
            "U11_MISSING_PRESERVE_ON_DELETE",
            "U11_MISSING_PATH_PARAM_PREFIX",
            "U11_MISSING_TEMPLATE_PATCH",
            "U11_CASCADING_FINALIZER_PRESENT",
            "U11_NOT_MULTI_SOURCE",
            "U11_UNRESOLVED_OR_MISSING_PARAMS",
        ),
    ),
    ProbeSpec(
        fact_id="U19",
        title="Narrowed API/DNS ports and control-plane webhook callbacks to workload pods keep working",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§5.2, 14.1 (U19)",
        skip_reason_sandbox="requires standing dev-host CNI NetworkPolicy enforcement across control-plane, CoreDNS, and workload pods",
        failure_codes=(
            "U19_CP_API_PORT_UNREACHABLE",
            "U19_CP_NON_API_PORT_EXPOSED",
            "U19_COREDNS_DNS_PORT_UNREACHABLE",
            "U19_COREDNS_NON_DNS_PORT_EXPOSED",
            "U19_IN_CLUSTER_CLIENT_FAILED",
            "U19_WEBHOOK_CALLBACK_FAILED",
        ),
    ),
    ProbeSpec(
        fact_id="U20",
        title="Syncer runs with exact minimal ClusterRole and virtual PVCs bind against unreadable host StorageClass",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§5.6, 14.1 (U20)",
        skip_reason_sandbox="requires cluster-scoped ClusterRole creation (sandbox forbids ClusterRole creation)",
        failure_codes=(
            "U20_EMPTY_CLUSTER_ROLE",
            "U20_EXCESSIVE_VERBS",
            "U20_EXCESSIVE_RESOURCES",
            "U20_SYNCER_OVERPRIVILEGED_ACCESS",
            "U20_PVC_BIND_FAILED",
        ),
    ),
    ProbeSpec(
        fact_id="U21",
        title="Gateway Stream identification via SPIFFE or fail-closed source identity (delegated to WS2c)",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§6, 14.1 (U21)",
        skip_reason_sandbox="owned by WS2c (harness/probes/early/u21_gateway.py) and requires standing dev-host gateway + SPIRE",
        failure_codes=("U21_DELEGATION_ERROR",),
    ),
    ProbeSpec(
        fact_id="U22",
        title="Virtual API reachable via TLSRoute passthrough at <name>.<entry.domain> with OIDC token preserved",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§4.4, 14.1 (U22)",
        skip_reason_sandbox="requires standing dev-host Gateway API TLSRoute controller and DNS entry domain",
        failure_codes=(
            "U22_TLSROUTE_MISCONFIGURED",
            "U22_TLS_NOT_PASSTHROUGH",
            "U22_OIDC_TOKEN_NOT_PRESERVED",
            "U22_INVALID_TOKEN_ACCEPTED",
        ),
    ),
    ProbeSpec(
        fact_id="U23",
        title="Synced workload mounts read-only csi.spiffe.io for Stream SVID; layer pods excluded; rule A8 enforces CSI allowlist",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§4.4, 5.5, 5.7, 14.1 (U23)",
        skip_reason_sandbox="requires standing dev-host SPIRE CSI driver, ClusterSPIFFEID CRD, and ValidatingAdmissionPolicy A8",
        failure_codes=(
            "U23_INVALID_CSI_CONFIG",
            "U23_WORKLOAD_SVID_MISMATCH",
            "U23_LAYER_POD_RECEIVED_SVID",
            "U23_A8_ALLOWED_OTHER_CSI_DRIVER",
            "U23_A8_ALLOWED_WRITABLE_CSI",
        ),
    ),
    ProbeSpec(
        fact_id="U24",
        title="Controller SA & kernel K6 OIDC -> Git API auth works without static PAT",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§7.2, 14.1 (U24)",
        skip_reason_sandbox="requires standing dev-host identity service and Git provider API with OIDC token acceptance",
        failure_codes=(
            "U24_STATIC_PAT_USED",
            "U24_OIDC_EXCHANGE_FAILED",
            "U24_STATUS_POST_FAILED",
            "U24_STATUS_READBACK_MISSING",
            "U24_K6_OIDC_READ_FAILED",
        ),
    ),
)

EARLY_PROBE_SPEC_BY_ID: Mapping[str, ProbeSpec] = {spec.fact_id: spec for spec in EARLY_PROBE_SPECS}
WS2B_OWNED_FACT_IDS: tuple[str, ...] = tuple(
    spec.fact_id for spec in EARLY_PROBE_SPECS if spec.fact_id != "U21"
)
SANDBOX_FEASIBLE_FACT_IDS: tuple[str, ...] = tuple(
    spec.fact_id for spec in EARLY_PROBE_SPECS if spec.scope == ProbeScope.NAMESPACE_SANDBOX
)


# ---------------------------------------------------------------------------
# Pure helpers: pin loading, OSS compliance, PSS auditing, JWT/kubeconfig parsing
# ---------------------------------------------------------------------------


def load_ring_defaults(path: Path = RING_DEFAULTS_PATH) -> dict[str, Any]:
    """Loads charts/pins/vcluster-ring-defaults.yaml."""
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse as a YAML mapping")
    return data


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    """Extracts the first MAJOR.MINOR.PATCH tuple from a version string."""
    match = SEMVER_RE.search(raw)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_sandbox_namespace(namespace: str) -> str:
    """Validates a sandbox namespace DNS label and refuses shared system namespaces (B2)."""
    cleaned = namespace.strip()
    if not DNS_LABEL_RE.fullmatch(cleaned):
        raise ValueError(f"invalid sandbox namespace DNS label: {namespace!r}")
    if cleaned in FORBIDDEN_SANDBOX_NAMESPACES or cleaned.startswith("kube-"):
        raise ValueError(
            f"refusing forbidden system/shared namespace {cleaned!r} as sandbox target"
        )
    return cleaned


def _resolve_dotted_wildcard(node: Any, segments: Sequence[str], prefix: str = "") -> list[tuple[str, Any]]:
    if not segments:
        return [(prefix, node)]
    if not isinstance(node, Mapping):
        return []
    head, tail = segments[0], segments[1:]
    found: list[tuple[str, Any]] = []
    if head == "*":
        for key, value in node.items():
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            found.extend(_resolve_dotted_wildcard(value, tail, next_prefix))
    elif head in node:
        next_prefix = f"{prefix}.{head}" if prefix else head
        found.extend(_resolve_dotted_wildcard(node[head], tail, next_prefix))
    return found


def _get_dotted(node: Mapping[str, Any], dotted_path: str) -> tuple[bool, Any]:
    cur: Any = node
    for seg in dotted_path.split("."):
        if not isinstance(cur, Mapping) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _strict_equals(actual: Any, expected: Any) -> bool:
    if isinstance(expected, bool):
        return type(actual) is bool and actual == expected
    return actual == expected


def check_oss_compliance(
    values: Mapping[str, Any],
    ring_defaults: Mapping[str, Any] | None = None,
) -> list[tuple[str, str]]:
    """Checks vCluster Helm values against W32 ossCompliance rules in vcluster-ring-defaults.yaml."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    oss = defaults.get("ossCompliance")
    if not isinstance(oss, Mapping):
        return [("U1_PRO_FEATURE_ENABLED", "vcluster-ring-defaults.yaml missing ossCompliance section")]

    violations: list[tuple[str, str]] = []
    for req_path, expected in (oss.get("requiredValues") or {}).items():
        present, actual = _get_dotted(values, str(req_path))
        if not present or not _strict_equals(actual, expected):
            if req_path == "telemetry.enabled":
                code = "U1_TELEMETRY_ENABLED"
            elif req_path.startswith("controlPlane.coredns."):
                code = "U1_COREDNS_ENABLED"
            elif req_path == "networking.advanced.fallbackHostCluster":
                code = "U1_FALLBACK_HOST_CLUSTER"
            else:
                code = "U1_PRO_FEATURE_ENABLED"
            violations.append(
                (code, f"required value {req_path} expected {expected!r}, got {actual!r} (present={present})")
            )

    for rule in oss.get("forbiddenProKeys") or []:
        if not isinstance(rule, Mapping):
            continue
        path_str = str(rule.get("path", ""))
        kind = str(rule.get("kind", "presence"))
        if not path_str:
            continue
        for resolved_path, val in _resolve_dotted_wildcard(values, path_str.split(".")):
            if kind == "presence" and val is not None:
                violations.append(("U1_PRO_FEATURE_ENABLED", f"forbidden pro key {resolved_path!r} is present"))
            elif kind == "bool_false_only" and val is not False:
                code = (
                    "U1_COREDNS_ENABLED"
                    if resolved_path == "controlPlane.coredns.embedded"
                    else "U1_PRO_FEATURE_ENABLED"
                )
                violations.append((code, f"forbidden pro boolean {resolved_path!r} must be false, got {val!r}"))
            elif kind == "disabled_struct" and val is not None:
                if isinstance(val, Mapping):
                    enabled = val.get("enabled")
                    other_truthy = [
                        k for k, v in val.items() if k != "enabled" and v not in (None, False, "", [], {})
                    ]
                    if enabled is True or (enabled is not False and other_truthy):
                        violations.append(
                            ("U1_PRO_FEATURE_ENABLED", f"forbidden pro block {resolved_path!r} is enabled ({val!r})")
                        )
                else:
                    violations.append(
                        ("U1_PRO_FEATURE_ENABLED", f"forbidden pro block {resolved_path!r} has value {val!r}")
                    )
            elif kind == "empty_only" and val not in (None, [], {}, ""):
                violations.append(
                    ("U1_PRO_FEATURE_ENABLED", f"forbidden pro list/map {resolved_path!r} must be empty, got {val!r}")
                )

    return violations


def _extract_pod_spec(pod_or_spec: Mapping[str, Any]) -> Mapping[str, Any]:
    if "spec" in pod_or_spec and isinstance(pod_or_spec["spec"], Mapping):
        return pod_or_spec["spec"]
    return pod_or_spec


def _collect_pod_containers(pod_spec: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    containers: list[tuple[str, Mapping[str, Any]]] = []
    for section in ("initContainers", "containers", "ephemeralContainers"):
        items = pod_spec.get(section)
        if isinstance(items, list):
            for idx, item in enumerate(items):
                if isinstance(item, Mapping):
                    cname = str(item.get("name") or f"{section}[{idx}]")
                    containers.append((f"{section}.{cname}", item))
    return containers


def audit_container_restricted_pss(
    container: Mapping[str, Any],
    *,
    label: str,
    pod_sec: Mapping[str, Any],
    allowed_capabilities: frozenset[str] = frozenset(),
) -> list[str]:
    """Audits a single container/initContainer against Kubernetes `restricted` PSS + A8 capability/AppArmor rules."""
    violations: list[str] = []
    csec = container.get("securityContext")
    if not isinstance(csec, Mapping):
        csec = {}

    if csec.get("privileged") is True:
        violations.append(f"{label}.securityContext.privileged=true")
    if csec.get("allowPrivilegeEscalation") is not False:
        violations.append(
            f"{label}.securityContext.allowPrivilegeEscalation={csec.get('allowPrivilegeEscalation')!r} (must be false)"
        )

    c_non_root = csec.get("runAsNonRoot")
    eff_non_root = c_non_root if c_non_root is not None else pod_sec.get("runAsNonRoot")
    if eff_non_root is not True:
        violations.append(f"{label}.securityContext.runAsNonRoot={eff_non_root!r} (must be true)")

    c_uid = csec.get("runAsUser")
    if c_uid == 0:
        violations.append(f"{label}.securityContext.runAsUser=0 (root UID forbidden)")
    elif c_uid is None and pod_sec.get("runAsUser") == 0:
        violations.append(f"pod.securityContext.runAsUser=0 inherited by {label}")

    c_seccomp = csec.get("seccompProfile")
    eff_seccomp = c_seccomp if isinstance(c_seccomp, Mapping) else pod_sec.get("seccompProfile")
    seccomp_type = eff_seccomp.get("type") if isinstance(eff_seccomp, Mapping) else None
    if seccomp_type not in RESTRICTED_ALLOWED_SECCOMP_TYPES:
        violations.append(
            f"{label}.securityContext.seccompProfile.type={seccomp_type!r} (must be RuntimeDefault or Localhost)"
        )

    # AppArmor profile (Kubernetes 1.30+ field)
    c_apparmor = csec.get("appArmorProfile")
    if isinstance(c_apparmor, Mapping):
        aa_type = c_apparmor.get("type")
        if aa_type not in RESTRICTED_ALLOWED_APPARMOR_TYPES:
            violations.append(f"{label}.securityContext.appArmorProfile.type={aa_type!r} (unconfined/invalid)")

    # Capabilities: drop ALL, zero added capabilities unless explicitly permitted
    # (e.g. NET_BIND_SERVICE on layer-owned host-side CoreDNS under restricted PSS; A8 forbids all added caps on synced pods).
    caps = csec.get("capabilities")
    if not isinstance(caps, Mapping):
        violations.append(f"{label}.securityContext.capabilities.drop missing ALL")
    else:
        drop_list = caps.get("drop")
        dropped_upper = {str(item).upper() for item in drop_list} if isinstance(drop_list, list) else set()
        if "ALL" not in dropped_upper:
            violations.append(f"{label}.securityContext.capabilities.drop={drop_list!r} (must include ALL)")
        add_list = caps.get("add")
        if isinstance(add_list, list) and len(add_list) > 0:
            allowed_upper = {c.upper() for c in allowed_capabilities}
            disallowed = [item for item in add_list if str(item).upper() not in allowed_upper]
            if disallowed:
                violations.append(
                    f"{label}.securityContext.capabilities.add={add_list!r} (disallowed capabilities: {disallowed!r})"
                )

    for port in container.get("ports") or []:
        if isinstance(port, Mapping) and port.get("hostPort"):
            violations.append(f"{label}.ports.hostPort={port.get('hostPort')!r} (hostPort forbidden)")

    proc_mount = csec.get("procMount")
    if proc_mount not in (None, "Default"):
        violations.append(f"{label}.securityContext.procMount={proc_mount!r} (must be Default)")

    selinux = csec.get("seLinuxOptions")
    if isinstance(selinux, Mapping):
        if selinux.get("type", "") not in RESTRICTED_ALLOWED_SELINUX_TYPES:
            violations.append(f"{label}.securityContext.seLinuxOptions.type={selinux.get('type')!r}")
        if selinux.get("user"):
            violations.append(f"{label}.securityContext.seLinuxOptions.user={selinux.get('user')!r}")
        if selinux.get("role"):
            violations.append(f"{label}.securityContext.seLinuxOptions.role={selinux.get('role')!r}")

    return violations


def audit_pod_restricted_pss(
    pod_or_spec: Mapping[str, Any],
    *,
    allowed_capabilities: frozenset[str] = frozenset(),
) -> list[str]:
    """Audits a Kubernetes Pod or PodSpec against Pod Security Standard `restricted` including AppArmor."""
    spec = _extract_pod_spec(pod_or_spec)
    violations: list[str] = []

    for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(host_flag) is True:
            violations.append(f"spec.{host_flag}=true")

    # Legacy AppArmor pod annotations
    annotations = (pod_or_spec.get("metadata") or {}).get("annotations") if isinstance(pod_or_spec, Mapping) else None
    if isinstance(annotations, Mapping):
        for ann_key, ann_val in annotations.items():
            if str(ann_key).startswith(APPARMOR_ANNOTATION_PREFIX):
                val_str = str(ann_val)
                if val_str != "runtime/default" and not val_str.startswith("localhost/"):
                    violations.append(f"metadata.annotations[{ann_key}]={val_str!r} (disallowed AppArmor profile)")

    for vol in spec.get("volumes") or []:
        if not isinstance(vol, Mapping):
            continue
        vname = str(vol.get("name", "<unnamed>"))
        for vtype in (k for k in vol.keys() if k != "name" and vol[k] is not None):
            if vtype not in RESTRICTED_ALLOWED_VOLUME_TYPES:
                violations.append(f"spec.volumes[{vname}].{vtype} (disallowed volume type)")

    pod_sec = spec.get("securityContext")
    if not isinstance(pod_sec, Mapping):
        pod_sec = {}

    if pod_sec.get("runAsUser") == 0:
        violations.append("spec.securityContext.runAsUser=0")

    pod_apparmor = pod_sec.get("appArmorProfile")
    if isinstance(pod_apparmor, Mapping):
        aa_type = pod_apparmor.get("type")
        if aa_type not in RESTRICTED_ALLOWED_APPARMOR_TYPES:
            violations.append(f"spec.securityContext.appArmorProfile.type={aa_type!r} (unconfined/invalid)")

    for sc in pod_sec.get("sysctls") or []:
        if isinstance(sc, Mapping):
            sc_name = str(sc.get("name", ""))
            if sc_name and sc_name not in RESTRICTED_ALLOWED_SYSCTLS:
                violations.append(f"spec.securityContext.sysctls[{sc_name}] (unsafe sysctl)")

    pod_selinux = pod_sec.get("seLinuxOptions")
    if isinstance(pod_selinux, Mapping):
        if pod_selinux.get("type", "") not in RESTRICTED_ALLOWED_SELINUX_TYPES:
            violations.append(f"spec.securityContext.seLinuxOptions.type={pod_selinux.get('type')!r}")
        if pod_selinux.get("user"):
            violations.append(f"spec.securityContext.seLinuxOptions.user={pod_selinux.get('user')!r}")
        if pod_selinux.get("role"):
            violations.append(f"spec.securityContext.seLinuxOptions.role={pod_selinux.get('role')!r}")

    containers = _collect_pod_containers(spec)
    if not containers:
        violations.append("spec.containers is empty")
    for label, container in containers:
        violations.extend(
            audit_container_restricted_pss(
                container,
                label=label,
                pod_sec=pod_sec,
                allowed_capabilities=allowed_capabilities,
            )
        )

    return violations


def decode_jwt_claims(token: str) -> tuple[dict[str, Any] | None, str | None]:
    """Decodes an unverified JWS/JWT payload (base64url) to inspect claims such as `iss` and `sub`."""
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return None, "JWT must have 3 non-empty dot-separated segments"
    try:
        hdr = json.loads(base64.urlsafe_b64decode((parts[0] + "=" * (-len(parts[0]) % 4)).encode("ascii")).decode("utf-8"))
        pay = json.loads(base64.urlsafe_b64decode((parts[1] + "=" * (-len(parts[1]) % 4)).encode("ascii")).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return None, f"failed to decode JWT segments: {exc}"
    if not isinstance(hdr, dict) or not isinstance(pay, dict):
        return None, "JWT header and payload must be JSON objects"
    return pay, None


def parse_kubeconfig_server(kubeconfig_yaml: str) -> tuple[str | None, bool, str | None]:
    """Parses kubeconfig YAML and returns (server_url, has_ca_data, error_message)."""
    try:
        doc = yaml.safe_load(kubeconfig_yaml)
    except yaml.YAMLError as exc:
        return None, False, f"invalid kubeconfig YAML: {exc}"
    if not isinstance(doc, Mapping):
        return None, False, "kubeconfig must parse as a YAML mapping"
    clusters = doc.get("clusters")
    if not isinstance(clusters, list) or not clusters:
        return None, False, "kubeconfig missing clusters list"
    first = clusters[0]
    if not isinstance(first, Mapping) or not isinstance(first.get("cluster"), Mapping):
        return None, False, "kubeconfig clusters[0].cluster missing"
    cluster_obj = first["cluster"]
    server = cluster_obj.get("server")
    ca_data = cluster_obj.get("certificate-authority-data")
    if not isinstance(server, str) or not server.strip():
        return None, False, "kubeconfig clusters[0].cluster.server missing"
    has_ca = isinstance(ca_data, str) and bool(ca_data.strip())
    return server.strip(), has_ca, None


def _extract_vcluster_version_from_pod(pod: Mapping[str, Any]) -> str:
    """Extracts the deployed vCluster release semver from the live control-plane pod image tag."""
    spec = _extract_pod_spec(pod)
    for _, container in _collect_pod_containers(spec):
        image = str(container.get("image", ""))
        if "vcluster" in image.lower():
            without_digest = image.split("@", 1)[0]
            if ":" in without_digest:
                tag = without_digest.rsplit(":", 1)[1]
                ver = parse_semver(tag)
                if ver is not None:
                    return ".".join(str(x) for x in ver)
    return ""


# ---------------------------------------------------------------------------
# Pure deterministic evaluators for every WS2b early-probe fact
# ---------------------------------------------------------------------------


def evaluate_u1(
    obs: U1Observation,
    *,
    ring_defaults: Mapping[str, Any] | None = None,
) -> ProbeResult:
    """Evaluates U1: vCluster OSS starts at pinned version/digests with zero licence/pro features."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    sn = (obs.stream_name,)
    ms = max(0, int(obs.boot_elapsed_ms))

    pinned_ver = str((defaults.get("vclusterChart") or {}).get("version", ""))
    next_ver = str(((defaults.get("vclusterChart") or {}).get("nextEligibleRelease") or {}).get("version", ""))
    prev_ver = str(((defaults.get("vclusterChart") or {}).get("previousSupportedRelease") or {}).get("version", ""))
    allowed_versions = {v for v in (pinned_ver, next_ver, prev_ver) if v}
    parsed_obs = parse_semver(obs.vcluster_version)
    obs_ver_str = ".".join(str(x) for x in parsed_obs) if parsed_obs else obs.vcluster_version.strip()
    if not obs_ver_str or (allowed_versions and obs_ver_str not in allowed_versions):
        return _fail(
            "U1",
            "U1_UNPINNED_VERSION",
            f"vCluster version {obs.vcluster_version!r} not in pinned OSS set {sorted(allowed_versions)}",
            elapsed_ms=ms,
            stream_names=sn,
        )

    oss_violations = check_oss_compliance(obs.values, defaults)
    if oss_violations:
        code = oss_violations[0][0]
        return _fail(
            "U1",
            code,
            f"OSS compliance violation(s): {'; '.join(m for _, m in oss_violations)}",
            elapsed_ms=ms,
            stream_names=sn,
        )

    forbidden_patterns = [
        str(p).lower() for p in ((defaults.get("ossCompliance") or {}).get("forbiddenImagePatterns") or [])
    ]
    containers = _collect_pod_containers(_extract_pod_spec(obs.control_plane_pod))
    if not containers:
        return _fail("U1", "U1_NOT_READY", "control-plane pod spec contains no containers", elapsed_ms=ms, stream_names=sn)

    observed_images: list[str] = []
    for label, container in containers:
        image = str(container.get("image", "")).strip()
        observed_images.append(image)
        img_lower = image.lower()
        for pat in forbidden_patterns:
            if pat in img_lower:
                return _fail(
                    "U1",
                    "U1_PRO_IMAGE",
                    f"container {label} uses forbidden commercial/pro image {image!r} (matched {pat!r})",
                    elapsed_ms=ms,
                    stream_names=sn,
                )
        if not DIGEST_RE.search(image):
            return _fail(
                "U1",
                "U1_UNPINNED_IMAGE",
                f"container {label} image {image!r} lacks immutable @sha256:<64-hex> digest",
                elapsed_ms=ms,
                stream_names=sn,
            )

    for role_key, expected_ref in obs.expected_images.items():
        match = DIGEST_RE.search(expected_ref)
        if match and not any(img.endswith(match.group(0)) for img in observed_images):
            return _fail(
                "U1",
                "U1_DIGEST_MISMATCH",
                f"expected pinned {role_key} digest {match.group(0)} not found in pod images {observed_images}",
                elapsed_ms=ms,
                stream_names=sn,
            )

    for pattern in LICENCE_ERROR_PATTERNS:
        m = pattern.search(obs.logs or "")
        if m:
            return _fail(
                "U1",
                "U1_LICENCE_ERROR",
                f"control-plane logs reported licence/pro error matching {m.group(0)!r}",
                elapsed_ms=ms,
                stream_names=sn,
            )

    if not obs.ready:
        return _fail("U1", "U1_NOT_READY", "vCluster OSS control-plane pod did not become Ready", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U1",
        f"vcluster OSS {obs_ver_str} booted ready in {ms}ms; images={len(observed_images)} all digest-pinned OSS; "
        "telemetry=false coredns=false zero licence errors",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u2(obs: U2Observation) -> ProbeResult:
    """Evaluates U2: replicas: 0 accepted; measures sleep/wake durations and virtual state persistence."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.sleep_elapsed_ms)) + max(0, int(obs.wake_elapsed_ms))

    if not obs.scale_down_accepted or obs.sleeping_replicas_spec != 0:
        return _fail(
            "U2",
            "U2_SCALE_ZERO_REJECTED",
            f"replicas: 0 not accepted cleanly (accepted={obs.scale_down_accepted}, spec.replicas={obs.sleeping_replicas_spec})",
            elapsed_ms=ms,
            stream_names=sn,
        )
    if obs.sleeping_ready_pods != 0:
        return _fail(
            "U2",
            "U2_SLEEP_PODS_REMAINING",
            f"expected 0 ready control-plane pods while sleeping, observed {obs.sleeping_ready_pods}",
            elapsed_ms=ms,
            stream_names=sn,
        )
    if not obs.pvc_preserved:
        return _fail("U2", "U2_PVC_LOST", "control-plane PVC was not preserved Bound across sleep/wake cycle", elapsed_ms=ms, stream_names=sn)
    if not obs.scale_up_accepted or obs.woken_ready_pods < 1:
        return _fail(
            "U2",
            "U2_WAKE_FAILED",
            f"wake to replicas=1 failed (accepted={obs.scale_up_accepted}, readyPods={obs.woken_ready_pods})",
            elapsed_ms=ms,
            stream_names=sn,
        )
    if not obs.virtual_api_reachable_after_wake:
        return _fail("U2", "U2_WAKE_API_UNREACHABLE", "virtual API server did not respond healthy after wake", elapsed_ms=ms, stream_names=sn)
    if not obs.state_survived_wake:
        return _fail("U2", "U2_STATE_LOST_AFTER_WAKE", "virtual cluster state sentinel ConfigMap did not survive sleep/wake", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U2",
        f"replicas=0 accepted; sleepMs={obs.sleep_elapsed_ms} wakeMs={obs.wake_elapsed_ms} "
        "pvcPreserved=true virtualApiReachable=true stateSurvivedWake=true",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u3(obs: U3Observation, *, elapsed_ms: int = 0) -> ProbeResult:
    """Evaluates U3: synced pod marker/namespace labels, layer pod exclusion, and anti-spoofing."""
    sn = (obs.stream_name,)
    ms = max(0, int(elapsed_ms))

    synced_labels = (obs.synced_pod.get("metadata") or {}).get("labels") or {}
    if synced_labels.get(VCLUSTER_MARKER_LABEL) != obs.release_name:
        return _fail(
            "U3",
            "U3_MISSING_OR_WRONG_MARKER_LABEL",
            f"synced host pod label {VCLUSTER_MARKER_LABEL!r}={synced_labels.get(VCLUSTER_MARKER_LABEL)!r}, expected {obs.release_name!r}",
            elapsed_ms=ms,
            stream_names=sn,
        )
    if synced_labels.get(VCLUSTER_NAMESPACE_LABEL) != obs.expected_virtual_namespace:
        return _fail(
            "U3",
            "U3_MISSING_OR_WRONG_NAMESPACE_LABEL",
            f"synced host pod label {VCLUSTER_NAMESPACE_LABEL!r}={synced_labels.get(VCLUSTER_NAMESPACE_LABEL)!r}, expected {obs.expected_virtual_namespace!r}",
            elapsed_ms=ms,
            stream_names=sn,
        )

    for pod in obs.layer_owned_pods:
        meta = pod.get("metadata") or {}
        labels = meta.get("labels") or {}
        if VCLUSTER_MARKER_LABEL in labels or VCLUSTER_NAMESPACE_LABEL in labels:
            return _fail(
                "U3",
                "U3_LAYER_POD_CARRIES_SYNCER_LABEL",
                f"layer-owned pod {meta.get('name', '<unnamed>')!r} carries syncer label(s)",
                elapsed_ms=ms,
                stream_names=sn,
            )

    tampered = obs.tampered_virtual_pod_host_labels
    if (
        tampered.get(VCLUSTER_MARKER_LABEL) != obs.release_name
        or tampered.get(VCLUSTER_NAMESPACE_LABEL) != obs.spoof_attempt_virtual_namespace
    ):
        return _fail(
            "U3",
            "U3_TENANT_TAMPERED_MARKER_LABEL",
            f"tenant admin altered/spoofed host syncer labels: managed-by={tampered.get(VCLUSTER_MARKER_LABEL)!r}, "
            f"namespace={tampered.get(VCLUSTER_NAMESPACE_LABEL)!r}",
            elapsed_ms=ms,
            stream_names=sn,
        )

    return _pass(
        "U3",
        f"synced pod carries {VCLUSTER_MARKER_LABEL}={obs.release_name} and "
        f"{VCLUSTER_NAMESPACE_LABEL}={obs.expected_virtual_namespace}; "
        f"{len(obs.layer_owned_pods)} layer-owned pod(s) carry neither; tenant spoof/alter attempt overwritten by syncer",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u4(obs: U4Observation) -> ProbeResult:
    """Evaluates U4: public SA signing keys from /openid/v1/jwks with zero private JWK fields."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if obs.read_signing_key_secret:
        return _fail("U4", "U4_READ_SIGNING_SECRET", "must read /openid/v1/jwks without accessing any signing-key Secret", elapsed_ms=ms, stream_names=sn)
    if "application/jwk-set+json" not in (obs.accept_header_sent or "").lower():
        return _fail("U4", "U4_MISSING_ACCEPT_HEADER", f"Accept header {obs.accept_header_sent!r} missing 'application/jwk-set+json'", elapsed_ms=ms, stream_names=sn)
    if obs.http_status != 200 or not isinstance(obs.jwks_payload, Mapping):
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return _fail("U4", "U4_JWKS_HTTP_ERROR", f"/openid/v1/jwks returned HTTP {obs.http_status} or non-object payload{extra}", elapsed_ms=ms, stream_names=sn)

    keys = obs.jwks_payload.get("keys")
    if not isinstance(keys, list) or len(keys) == 0:
        return _fail("U4", "U4_EMPTY_JWKS", "/openid/v1/jwks returned empty or missing 'keys' array", elapsed_ms=ms, stream_names=sn)

    kids: list[str] = []
    for idx, jwk in enumerate(keys):
        if not isinstance(jwk, Mapping):
            return _fail("U4", "U4_INVALID_JWK", f"JWKS keys[{idx}] is not a JSON object", elapsed_ms=ms, stream_names=sn)
        leaked = sorted(PRIVATE_JWK_FIELDS.intersection(jwk.keys()))
        if leaked:
            return _fail("U4", "U4_PRIVATE_KEY_FIELD", f"JWKS keys[{idx}] leaked private/symmetric field(s): {leaked}", elapsed_ms=ms, stream_names=sn)
        kty = str(jwk.get("kty", ""))
        if kty == "oct":
            return _fail("U4", "U4_PRIVATE_KEY_FIELD", f"JWKS keys[{idx}] has symmetric kty='oct'", elapsed_ms=ms, stream_names=sn)
        if kty not in ALLOWED_PUBLIC_JWK_KTYS:
            return _fail("U4", "U4_INVALID_JWK", f"JWKS keys[{idx}] has unsupported kty={kty!r}", elapsed_ms=ms, stream_names=sn)
        kid = jwk.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            return _fail("U4", "U4_INVALID_JWK", f"JWKS keys[{idx}] missing non-empty 'kid'", elapsed_ms=ms, stream_names=sn)
        if kty == "RSA" and (not jwk.get("n") or not jwk.get("e")):
            return _fail("U4", "U4_INVALID_JWK", f"RSA JWK keys[{idx}] missing 'n' or 'e'", elapsed_ms=ms, stream_names=sn)
        if kty == "EC" and (not jwk.get("crv") or not jwk.get("x") or not jwk.get("y")):
            return _fail("U4", "U4_INVALID_JWK", f"EC JWK keys[{idx}] missing 'crv', 'x', or 'y'", elapsed_ms=ms, stream_names=sn)
        if kty == "OKP" and (not jwk.get("crv") or not jwk.get("x")):
            return _fail("U4", "U4_INVALID_JWK", f"OKP JWK keys[{idx}] missing 'crv' or 'x'", elapsed_ms=ms, stream_names=sn)
        kids.append(kid)

    return _pass(
        "U4",
        f"/openid/v1/jwks returned HTTP 200 with {len(keys)} public JWK(s) (kids={kids}); "
        "zero private fields; fetched directly from virtual API without reading any signing-key Secret",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u5(obs: U5Observation) -> ProbeResult:
    """Evaluates U5: Keycloak >= 26.6 RFC 7523 virtual SA token assertion & cross-Stream rejection."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    kc_ver = parse_semver(obs.keycloak_version)
    if kc_ver is None or kc_ver < (26, 6, 0):
        return _fail("U5", "U5_KEYCLOAK_VERSION_TOO_OLD", f"Keycloak version {obs.keycloak_version!r} < 26.6.0", elapsed_ms=ms, stream_names=sn)
    if obs.used_static_client_secret or not obs.used_static_jwks:
        return _fail("U5", "U5_STATIC_SECRET_OR_NON_STATIC_JWKS", f"must use static JWKS without client secret (staticSecret={obs.used_static_client_secret}, staticJwks={obs.used_static_jwks})", elapsed_ms=ms, stream_names=sn)
    claims, err = decode_jwt_claims(obs.projected_sa_jwt)
    if err is not None or claims is None:
        return _fail("U5", "U5_INVALID_JWT", f"projected virtual SA token invalid: {err}", elapsed_ms=ms, stream_names=sn)
    actual_iss = claims.get("iss")
    actual_sub = str(claims.get("sub", ""))
    if actual_iss != obs.expected_issuer or not actual_sub.startswith("system:serviceaccount:"):
        return _fail("U5", "U5_ISSUER_MISMATCH", f"projected SA JWT iss={actual_iss!r} (expected {obs.expected_issuer!r}), sub={actual_sub!r}", elapsed_ms=ms, stream_names=sn)
    if obs.own_stream_token_status != 200 or not obs.own_stream_access_token_present:
        return _fail("U5", "U5_OWN_ASSERTION_REJECTED", f"Keycloak rejected own-Stream RFC 7523 assertion (status={obs.own_stream_token_status})", elapsed_ms=ms, stream_names=sn)
    if obs.cross_stream_token_status not in (400, 401, 403) or obs.cross_stream_access_token_present:
        return _fail("U5", "U5_CROSS_STREAM_ACCEPTED", f"Keycloak failed to reject cross-Stream assertion (status={obs.cross_stream_token_status})", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U5",
        f"Keycloak {obs.keycloak_version} accepted RFC 7523 assertion for iss={actual_iss} (HTTP {obs.own_stream_token_status}) "
        f"and rejected cross-Stream assertion (HTTP {obs.cross_stream_token_status})",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u6(obs: U6Observation) -> ProbeResult:
    """Evaluates U6: exported vc-<name>-access and read-only vc-<name>-coredns kubeconfig Secrets."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if not obs.access_kubeconfig_yaml or not obs.coredns_kubeconfig_yaml:
        return _fail("U6", "U6_SECRET_MISSING_OR_INVALID", f"missing exported kubeconfig Secret data ({obs.access_secret_name}/{obs.coredns_secret_name})", elapsed_ms=ms, stream_names=sn)

    acc_server, acc_ca, acc_err = parse_kubeconfig_server(obs.access_kubeconfig_yaml)
    dns_server, dns_ca, dns_err = parse_kubeconfig_server(obs.coredns_kubeconfig_yaml)
    if acc_err or dns_err:
        return _fail("U6", "U6_SECRET_MISSING_OR_INVALID", f"invalid kubeconfig YAML: access={acc_err}, coredns={dns_err}", elapsed_ms=ms, stream_names=sn)
    if acc_server != obs.expected_server_url or dns_server != obs.expected_server_url or not acc_ca or not dns_ca:
        return _fail("U6", "U6_SERVER_URL_MISMATCH", f"expected server={obs.expected_server_url!r} with CA; got access=({acc_server!r}, ca={acc_ca}), coredns=({dns_server!r}, ca={dns_ca})", elapsed_ms=ms, stream_names=sn)
    if not obs.access_can_list_namespaces:
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return _fail("U6", "U6_ACCESS_KUBECONFIG_FAILED", f"{obs.access_secret_name} failed to authenticate and list virtual namespaces{extra}", elapsed_ms=ms, stream_names=sn)
    if not obs.coredns_can_list_services or not obs.coredns_can_list_endpoints:
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return _fail("U6", "U6_COREDNS_READ_FAILED", f"{obs.coredns_secret_name} cannot read virtual Services/Endpoints (services={obs.coredns_can_list_services}, endpoints={obs.coredns_can_list_endpoints}){extra}", elapsed_ms=ms, stream_names=sn)
    if obs.coredns_bound_cluster_role != "view":
        return _fail("U6", "U6_COREDNS_OVERPRIVILEGED_ROLE", f"{obs.coredns_secret_name} bound to ClusterRole {obs.coredns_bound_cluster_role!r}, expected 'view'", elapsed_ms=ms, stream_names=sn)
    if obs.coredns_can_create_pods or obs.coredns_can_get_secrets:
        return _fail("U6", "U6_COREDNS_NOT_READONLY", f"{obs.coredns_secret_name} exceeded read-only scope (createPods={obs.coredns_can_create_pods}, getSecrets={obs.coredns_can_get_secrets})", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U6",
        f"both {obs.access_secret_name} and {obs.coredns_secret_name} target {obs.expected_server_url} with CA data; "
        "access lists namespaces; coredns bound to clusterRole=view (read-only verified)",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u7(obs: U7Observation) -> ProbeResult:
    """Evaluates U7: control plane & host-side CoreDNS restricted Pod Security Standard compliance."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    cp_violations = audit_pod_restricted_pss(obs.control_plane_pod)
    if cp_violations:
        return _fail("U7", "U7_CONTROL_PLANE_PSS_VIOLATION", f"control-plane pod violates restricted PSS (A8 fallback candidate): {'; '.join(cp_violations)}", elapsed_ms=ms, stream_names=sn)

    if obs.coredns_pod is None:
        return _fail("U7", "U7_COREDNS_MISSING", "host-side CoreDNS pod spec was not provided for restricted PSS audit", elapsed_ms=ms, stream_names=sn)

    dns_violations = audit_pod_restricted_pss(
        obs.coredns_pod,
        allowed_capabilities=frozenset({"NET_BIND_SERVICE"}),
    )
    if dns_violations:
        return _fail("U7", "U7_COREDNS_PSS_VIOLATION", f"host-side CoreDNS pod violates restricted PSS: {'; '.join(dns_violations)}", elapsed_ms=ms, stream_names=sn)

    if obs.rewrite_hosts_enabled:
        if obs.rewrite_hosts_init_container is None:
            return _fail("U7", "U7_REWRITE_HOSTS_UNOBSERVED", "rewriteHosts is enabled but no injected initContainer was observed on the synced pod", elapsed_ms=ms, stream_names=sn)
        rw_violations = audit_container_restricted_pss(
            obs.rewrite_hosts_init_container, label="initContainers.rewrite-hosts", pod_sec={}
        )
        if rw_violations:
            return _fail("U7", "U7_REWRITE_HOSTS_PSS_VIOLATION", f"rewriteHosts initContainer violates restricted PSS: {'; '.join(rw_violations)}", elapsed_ms=ms, stream_names=sn)

    psa_warnings = [w for w in obs.api_server_psa_warnings if "podsecurity" in w.lower() and "restricted" in w.lower()]
    if psa_warnings:
        return _fail("U7", "U7_API_PSA_WARNING", f"Kubernetes API server emitted restricted PodSecurity warning(s): {'; '.join(psa_warnings)}", elapsed_ms=ms, stream_names=sn)

    audited = ["control-plane", "host-side CoreDNS"] + (["rewriteHosts initContainer"] if obs.rewrite_hosts_enabled else [])
    return _pass(
        "U7",
        f"restricted Pod Security audit passed with 0 violations across {', '.join(audited)}; 0 API-server restricted PSA warnings",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u8(obs: U8Observation) -> ProbeResult:
    """Evaluates U8: host CNI policies, hostname-scoped CP DNS filter, and no host SA token."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if obs.probe_exec_error:
        return _fail("U8", "U8_PROBE_EXEC_FAILED", f"in-pod network probe execution error (cannot infer block): {obs.probe_exec_error}", elapsed_ms=ms, stream_names=sn)
    if obs.cni_policy_kind != "CiliumNetworkPolicy":
        return _fail("U8", "U8_UNSUPPORTED_CNI_POLICY_KIND", f"host.cniPolicyKind={obs.cni_policy_kind!r}, expected 'CiliumNetworkPolicy' (D8/W32)", elapsed_ms=ms, stream_names=sn)
    if not obs.default_deny_present:
        return _fail("U8", "U8_DEFAULT_DENY_MISSING", "namespace missing default-deny-all Ingress+Egress NetworkPolicy with empty podSelector", elapsed_ms=ms, stream_names=sn)
    if not obs.cni_dns_policy_present or obs.std_netpol_allows_cp_host_dns:
        return _fail("U8", "U8_CP_DNS_FILTER_BYPASSED", f"control-plane host DNS must be filtered solely via CiliumNetworkPolicy matchName (cniDns={obs.cni_dns_policy_present}, stdNetpolBypass={obs.std_netpol_allows_cp_host_dns})", elapsed_ms=ms, stream_names=sn)
    if not (obs.cp_api_server_egress_ok and obs.cp_identity_issuer_dns_ok and obs.cp_identity_service_matches_pods):
        return _fail("U8", "U8_CP_REQUIRED_EGRESS_FAILED", f"control-plane required egress failed (api={obs.cp_api_server_egress_ok}, issuerDns={obs.cp_identity_issuer_dns_ok}, identityPods={obs.cp_identity_service_matches_pods})", elapsed_ms=ms, stream_names=sn)
    if not obs.cp_arbitrary_external_dns_blocked:
        return _fail("U8", "U8_CP_EXTERNAL_DNS_ALLOWED", "control-plane arbitrary external DNS lookup was not blocked by CiliumNetworkPolicy L7 DNS filter", elapsed_ms=ms, stream_names=sn)
    if not obs.workload_host_api_blocked:
        return _fail("U8", "U8_WORKLOAD_REACHED_HOST_API", "synced workload pod reached host API server IP/port", elapsed_ms=ms, stream_names=sn)
    if not obs.workload_host_dns_blocked:
        return _fail("U8", "U8_WORKLOAD_REACHED_HOST_DNS", "synced workload pod reached host DNS IP/port", elapsed_ms=ms, stream_names=sn)
    if not obs.workload_identity_service_blocked:
        return _fail("U8", "U8_WORKLOAD_REACHED_IDENTITY", "synced workload pod reached identity service directly instead of gateway tokenProxyPath", elapsed_ms=ms, stream_names=sn)
    if obs.synced_pod_automount_sa_token is not False or obs.synced_pod_host_sa_token_present:
        return _fail("U8", "U8_HOST_SA_TOKEN_EXPOSED", f"synced workload pod holds host credential (automount={obs.synced_pod_automount_sa_token!r}, hostToken={obs.synced_pod_host_sa_token_present})", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U8",
        "default-deny + CiliumNetworkPolicy L7 DNS matchName verified; CP issuer DNS allowed and external DNS blocked; "
        "workload host API/DNS/identity blocked; zero host SA token",
        elapsed_ms=ms,
        stream_names=sn,
    )


def _corefile_has_forwarder(text: str) -> bool:
    """Returns True if any uncommented line in a Corefile contains a forward/proxy directive."""
    for raw_line in text.splitlines():
        stripped = raw_line.split("#", 1)[0]
        if COREFILE_FORWARD_RE.search(stripped):
            return True
    return False


def evaluate_u9(obs: U9Observation) -> ProbeResult:
    """Evaluates U9: replicated workspace/* services & host-side CoreDNS no-forwarder isolation."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    expected_dns_svc = f"kube-dns-x-kube-system-x-vc-{obs.stream_name}"
    if len(obs.stream_name) > STREAM_NAME_MAX_LEN or len(expected_dns_svc) > K8S_NAME_MAX_LEN or obs.coredns_service_name != expected_dns_svc:
        return _fail("U9", "U9_DNS_SERVICE_NAME_INVALID", f"host CoreDNS Service {obs.coredns_service_name!r} != {expected_dns_svc!r}", elapsed_ms=ms, stream_names=sn)

    if not obs.corefile_text.strip():
        return _fail("U9", "U9_COREFILE_HAS_FORWARDER", "host-side CoreDNS Corefile is empty or missing", elapsed_ms=ms, stream_names=sn)

    for raw_line in obs.corefile_text.splitlines():
        stripped = raw_line.split("#", 1)[0]
        if COREFILE_FORWARD_RE.search(stripped):
            return _fail("U9", "U9_COREFILE_HAS_FORWARDER", f"host-side CoreDNS Corefile contains forbidden forward directive: {stripped.strip()!r}", elapsed_ms=ms, stream_names=sn)

    required = ["workspace/gateway", "workspace/telemetry"]
    if obs.uses_kernel:
        required.append("workspace/kernel")
    required.extend(obs.expected_reach_services)

    unresolved = [s for s in required if not obs.resolved_services.get(s, False)]
    if unresolved:
        return _fail("U9", "U9_SERVICE_RESOLUTION_FAILED", f"replicated service(s) failed DNS resolution: {unresolved}", elapsed_ms=ms, stream_names=sn)
    unconnected = [s for s in required if not obs.connected_services.get(s, False)]
    if unconnected:
        return _fail("U9", "U9_SERVICE_CONNECT_FAILED", f"replicated service(s) resolved but failed TCP connect: {unconnected}", elapsed_ms=ms, stream_names=sn)
    if not obs.external_dns_blocked or not obs.host_service_dns_blocked:
        return _fail("U9", "U9_EXTERNAL_OR_HOST_DNS_RESOLVED", f"no-forwarder CoreDNS leaked DNS (externalBlocked={obs.external_dns_blocked}, hostBlocked={obs.host_service_dns_blocked})", elapsed_ms=ms, stream_names=sn)
    if not obs.virtual_admin_edit_blocked_external_dns:
        return _fail("U9", "U9_VIRTUAL_ADMIN_BYPASSED_DNS", "virtual admin edit bypassed host-side no-forwarder CoreDNS", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U9",
        f"{len(required)} replicated service(s) resolved & connected via {obs.coredns_service_name}; "
        "no-forwarder Corefile blocked external/host names even after virtual admin tamper attempt",
        elapsed_ms=ms,
        stream_names=sn,
    )


def _toleration_matches(actual: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    return all(actual.get(k) == expected[k] for k in ("key", "operator", "value", "effect") if k in expected)


def evaluate_u10(obs: U10Observation) -> ProbeResult:
    """Evaluates U10: synced pod placement options & awake idle pool: own scaling to 0 own-pool nodes."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if obs.vcluster_coredns_enabled:
        return _fail("U10", "U10_VCLUSTER_COREDNS_ENABLED", "controlPlane.coredns.enabled must be false so own-pool scales to 0 while awake", elapsed_ms=ms, stream_names=sn)
    if not obs.synced_pods:
        return _fail("U10", "U10_NO_SYNCED_PODS", "no synced workload pods observed to verify placement options", elapsed_ms=ms, stream_names=sn)

    for pod in obs.synced_pods:
        pname = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
        spec = _extract_pod_spec(pod)
        ns_sel = spec.get("nodeSelector") or {}
        for k, v in obs.expected_node_selector.items():
            if ns_sel.get(k) != v:
                return _fail("U10", "U10_MISSING_NODE_SELECTOR", f"synced pod {pname!r} missing nodeSelector {k}={v!r}", elapsed_ms=ms, stream_names=sn)
        tols = spec.get("tolerations") or []
        for exp_tol in obs.expected_tolerations:
            if not any(isinstance(t, Mapping) and _toleration_matches(t, exp_tol) for t in tols):
                return _fail("U10", "U10_MISSING_TOLERATION", f"synced pod {pname!r} missing required toleration {exp_tol!r}", elapsed_ms=ms, stream_names=sn)
        if obs.expected_runtime_class is not None and spec.get("runtimeClassName") != obs.expected_runtime_class:
            return _fail("U10", "U10_WRONG_RUNTIME_CLASS", f"synced pod {pname!r} runtimeClassName={spec.get('runtimeClassName')!r}, expected {obs.expected_runtime_class!r}", elapsed_ms=ms, stream_names=sn)
        if spec.get("priorityClassName") != obs.expected_priority_class:
            return _fail("U10", "U10_WRONG_PRIORITY_CLASS", f"synced pod {pname!r} priorityClassName={spec.get('priorityClassName')!r}, expected {obs.expected_priority_class!r}", elapsed_ms=ms, stream_names=sn)

    dns_sel = _extract_pod_spec(obs.coredns_pod).get("nodeSelector") or {}
    for k, v in obs.control_plane_node_selector.items():
        if dns_sel.get(k) != v:
            return _fail("U10", "U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL", f"host-side CoreDNS pod missing controlPlane nodeSelector {k}={v!r}", elapsed_ms=ms, stream_names=sn)

    if obs.stream_pool == "own" and obs.idle_own_pool_node_count != 0:
        return _fail("U10", "U10_OWN_POOL_NOT_SCALED_TO_ZERO", f"awake idle pool=own Stream kept {obs.idle_own_pool_node_count!r} own-pool node(s)", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U10",
        f"all {len(obs.synced_pods)} synced pod(s) verified (pool={obs.stream_pool}, runtime={obs.stream_runtime}, "
        f"priorityClass={obs.expected_priority_class}); CoreDNS on controlPlane pool; idleOwnPoolNodes={obs.idle_own_pool_node_count}",
        elapsed_ms=ms,
        stream_names=sn,
    )


def _has_unresolved_go_template(node: Any) -> bool:
    if isinstance(node, str):
        return "{{" in node or "}}" in node
    if isinstance(node, Mapping):
        return any(_has_unresolved_go_template(k) or _has_unresolved_go_template(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_unresolved_go_template(item) for item in node)
    return False


def _source_contains_exact_string(node: Any, expected: str) -> bool:
    if isinstance(node, str):
        return node == expected
    if isinstance(node, Mapping):
        return any(_source_contains_exact_string(v, expected) for v in node.values())
    if isinstance(node, list):
        return any(_source_contains_exact_string(item, expected) for item in node)
    return False


def evaluate_u11(obs: U11Observation) -> ProbeResult:
    """Evaluates U11: Argo CD ApplicationSet Matrix of two Git children + templatePatch filling both sources."""
    sn = (obs.expected_stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    spec = obs.applicationset_manifest.get("spec")
    if not isinstance(spec, Mapping):
        return _fail("U11", "U11_GOTEMPLATE_MISCONFIGURED", "ApplicationSet missing spec mapping", elapsed_ms=ms, stream_names=sn)
    go_opts = spec.get("goTemplateOptions") or []
    if spec.get("goTemplate") is not True or "missingkey=error" not in go_opts:
        return _fail("U11", "U11_GOTEMPLATE_MISCONFIGURED", f"ApplicationSet must set goTemplate=true with missingkey=error (got {go_opts!r})", elapsed_ms=ms, stream_names=sn)
    if (spec.get("syncPolicy") or {}).get("preserveResourcesOnDeletion") is not True:
        return _fail("U11", "U11_MISSING_PRESERVE_ON_DELETE", "ApplicationSet spec.syncPolicy.preserveResourcesOnDeletion must be true (W37)", elapsed_ms=ms, stream_names=sn)

    matrix_children: list[Any] = []
    for gen in spec.get("generators") or []:
        if isinstance(gen, Mapping) and isinstance(gen.get("matrix"), Mapping):
            matrix_children = list(gen["matrix"].get("generators") or [])
            break
    git_prefixes = [
        str(c["git"]["pathParamPrefix"]).strip()
        for c in matrix_children
        if isinstance(c, Mapping) and isinstance(c.get("git"), Mapping) and str(c["git"].get("pathParamPrefix", "")).strip()
    ]
    if len(matrix_children) != 2 or len(git_prefixes) != 2 or len(set(git_prefixes)) != 2:
        return _fail("U11", "U11_MISSING_PATH_PARAM_PREFIX", f"Matrix requires two Git children with distinct pathParamPrefix (found {git_prefixes!r})", elapsed_ms=ms, stream_names=sn)

    template_patch = spec.get("templatePatch")
    if not isinstance(template_patch, str) or not template_patch.strip():
        return _fail("U11", "U11_MISSING_TEMPLATE_PATCH", "ApplicationSet missing non-empty spec.templatePatch", elapsed_ms=ms, stream_names=sn)

    app_meta = obs.rendered_application.get("metadata") or {}
    if ARGOCD_CASCADING_FINALIZER in (app_meta.get("finalizers") or []):
        return _fail("U11", "U11_CASCADING_FINALIZER_PRESENT", f"rendered Application carries forbidden cascading finalizer {ARGOCD_CASCADING_FINALIZER!r}", elapsed_ms=ms, stream_names=sn)

    sources = (obs.rendered_application.get("spec") or {}).get("sources")
    if not isinstance(sources, list) or len(sources) != 2:
        return _fail("U11", "U11_NOT_MULTI_SOURCE", f"rendered Application spec.sources must contain 2 sources, got {len(sources) if isinstance(sources, list) else None}", elapsed_ms=ms, stream_names=sn)

    if _has_unresolved_go_template(obs.rendered_application):
        return _fail("U11", "U11_UNRESOLVED_OR_MISSING_PARAMS", "rendered Application still contains unresolved Go template delimiters", elapsed_ms=ms, stream_names=sn)

    # Verify BOTH sources have rendered helm valuesObject / parameters from stream and installation (M3).
    expected_release = f"vc-{obs.expected_stream_name}"
    src0_helm = sources[0].get("helm") if isinstance(sources[0], Mapping) else None
    src1_helm = sources[1].get("helm") if isinstance(sources[1], Mapping) else None
    src0_ok = (
        isinstance(src0_helm, Mapping)
        and src0_helm.get("releaseName") == expected_release
        and isinstance(src0_helm.get("valuesObject"), Mapping)
        and len(src0_helm["valuesObject"]) > 0
    )
    src1_vals = src1_helm.get("valuesObject") if isinstance(src1_helm, Mapping) else None
    src1_ok = (
        isinstance(src1_vals, Mapping)
        and _source_contains_exact_string(src1_vals, obs.expected_installation_name)
        and _source_contains_exact_string(src1_vals, obs.expected_stream_name)
    )
    app_name_ok = app_meta.get("name") == f"stream-{obs.expected_stream_name}"
    if not (app_name_ok and src0_ok and src1_ok):
        return _fail(
            "U11",
            "U11_UNRESOLVED_OR_MISSING_PARAMS",
            f"templatePatch did not fill both sources with stream={obs.expected_stream_name!r} and "
            f"installation={obs.expected_installation_name!r} (appNameOk={app_name_ok}, src0Ok={src0_ok}, src1Ok={src1_ok})",
            elapsed_ms=ms,
            stream_names=sn,
        )

    return _pass(
        "U11",
        f"ApplicationSet Matrix (prefixes={git_prefixes}) + templatePatch rendered 2-source Application "
        f"stream-{obs.expected_stream_name} with both vCluster and boundary sources populated for installation={obs.expected_installation_name}",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u19(obs: U19Observation) -> ProbeResult:
    """Evaluates U19: narrowed API/DNS ports & control-plane callbacks to workload webhooks."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if not obs.workload_to_cp_api_port_ok:
        return _fail("U19", "U19_CP_API_PORT_UNREACHABLE", "workload pod could not reach control plane API port", elapsed_ms=ms, stream_names=sn)
    if not obs.workload_to_cp_non_api_port_blocked:
        return _fail("U19", "U19_CP_NON_API_PORT_EXPOSED", "workload pod reached a non-API port on control plane", elapsed_ms=ms, stream_names=sn)
    if not (obs.workload_to_coredns_udp_1053_ok and obs.workload_to_coredns_tcp_1053_ok):
        return _fail("U19", "U19_COREDNS_DNS_PORT_UNREACHABLE", f"CoreDNS port 1053 failed (udp={obs.workload_to_coredns_udp_1053_ok}, tcp={obs.workload_to_coredns_tcp_1053_ok})", elapsed_ms=ms, stream_names=sn)
    if not obs.workload_to_coredns_non_dns_port_blocked:
        return _fail("U19", "U19_COREDNS_NON_DNS_PORT_EXPOSED", "workload pod reached a non-DNS port on host-side CoreDNS", elapsed_ms=ms, stream_names=sn)
    if not obs.in_cluster_client_api_call_ok:
        return _fail("U19", "U19_IN_CLUSTER_CLIENT_FAILED", "in-cluster Kubernetes client failed under narrowed API/DNS policies", elapsed_ms=ms, stream_names=sn)
    if not obs.cp_to_workload_webhook_callback_ok:
        return _fail("U19", "U19_WEBHOOK_CALLBACK_FAILED", "control-plane callback to workload webhook failed", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U19",
        "workload->CP API-only port and workload->CoreDNS 1053 UDP/TCP verified; non-API/DNS ports blocked; "
        "in-cluster client and CP->workload webhook callback succeeded",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u20(obs: U20Observation) -> ProbeResult:
    """Evaluates U20: minimal syncer ClusterRole & virtual PVC binding against unreadable StorageClass."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    rules = obs.cluster_role.get("rules")
    if not isinstance(rules, list) or not rules:
        return _fail("U20", "U20_EMPTY_CLUSTER_ROLE", "syncer ClusterRole has empty or missing rules", elapsed_ms=ms, stream_names=sn)

    seen_resources: set[str] = set()
    for idx, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            continue
        verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
        extra_verbs = sorted(verbs - U20_ALLOWED_VERBS)
        if extra_verbs or not verbs:
            return _fail("U20", "U20_EXCESSIVE_VERBS", f"syncer ClusterRole rules[{idx}] grants non-minimal verb(s): {extra_verbs or ['<empty>']}", elapsed_ms=ms, stream_names=sn)
        resources = {str(r).lower() for r in (rule.get("resources") or [])}
        extra_res = sorted(resources - U20_ALLOWED_RESOURCES)
        if extra_res or not resources:
            return _fail("U20", "U20_EXCESSIVE_RESOURCES", f"syncer ClusterRole rules[{idx}] grants forbidden resource(s): {extra_res or ['<empty>']}", elapsed_ms=ms, stream_names=sn)
        seen_resources.update(resources)

    if obs.syncer_can_read_storageclasses or obs.syncer_can_read_nodes or obs.syncer_can_read_secrets_clusterwide:
        return _fail(
            "U20",
            "U20_SYNCER_OVERPRIVILEGED_ACCESS",
            f"syncer SA holds forbidden cluster-wide read access (storageclasses={obs.syncer_can_read_storageclasses}, "
            f"nodes={obs.syncer_can_read_nodes}, secrets={obs.syncer_can_read_secrets_clusterwide})",
            elapsed_ms=ms,
            stream_names=sn,
        )
    if not obs.pvc_storage_class_name.strip() or not obs.pvc_bound:
        return _fail("U20", "U20_PVC_BIND_FAILED", f"virtual PVC naming host StorageClass {obs.pvc_storage_class_name!r} failed to bind", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U20",
        f"syncer ClusterRole restricted to read-only {sorted(seen_resources)}; storageclasses/nodes/secrets denied; "
        f"virtual PVC bound against host StorageClass {obs.pvc_storage_class_name!r}",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u22(obs: U22Observation) -> ProbeResult:
    """Evaluates U22: virtual API reachable via TLSRoute passthrough with OIDC bearer token preserved."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    kind = obs.tlsroute_manifest.get("kind")
    spec = obs.tlsroute_manifest.get("spec") if isinstance(obs.tlsroute_manifest.get("spec"), Mapping) else {}
    hostnames = list(spec.get("hostnames") or [])
    has_backend = any(
        isinstance(r, Mapping) and isinstance(r.get("backendRefs"), list) and len(r["backendRefs"]) > 0
        for r in (spec.get("rules") or [])
    )
    if kind != "TLSRoute" or obs.expected_hostname not in hostnames or not has_backend:
        return _fail("U22", "U22_TLSROUTE_MISCONFIGURED", f"TLSRoute invalid (kind={kind!r}, hostnames={hostnames!r}, hasBackend={has_backend})", elapsed_ms=ms, stream_names=sn)
    if not obs.tls_passthrough_verified:
        return _fail("U22", "U22_TLS_NOT_PASSTHROUGH", f"TLS connection to {obs.expected_hostname} did not present virtual API passthrough cert", elapsed_ms=ms, stream_names=sn)
    if not obs.oidc_bearer_token_accepted:
        return _fail("U22", "U22_OIDC_TOKEN_NOT_PRESERVED", f"virtual API SelfSubjectReview at {obs.expected_hostname} did not authenticate OIDC bearer token", elapsed_ms=ms, stream_names=sn)
    if not obs.invalid_oidc_token_rejected:
        return _fail("U22", "U22_INVALID_TOKEN_ACCEPTED", f"virtual API at {obs.expected_hostname} failed to reject invalid OIDC bearer token", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U22",
        f"TLSRoute passthrough at {obs.expected_hostname} verified against virtual CA; SelfSubjectReview authenticated OIDC bearer token and rejected invalid token",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u23(obs: U23Observation) -> ProbeResult:
    """Evaluates U23: read-only csi.spiffe.io SVID on synced workloads only + A8 enforcement."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if obs.workload_csi_driver != "csi.spiffe.io" or not obs.workload_csi_read_only:
        return _fail("U23", "U23_INVALID_CSI_CONFIG", f"workload CSI volume must use driver='csi.spiffe.io' with readOnly=true (got {obs.workload_csi_driver!r}, readOnly={obs.workload_csi_read_only})", elapsed_ms=ms, stream_names=sn)
    if obs.workload_svid_uri != obs.expected_spiffe_id:
        return _fail("U23", "U23_WORKLOAD_SVID_MISMATCH", f"synced workload SVID URI={obs.workload_svid_uri!r}, expected {obs.expected_spiffe_id!r}", elapsed_ms=ms, stream_names=sn)
    if obs.control_plane_received_svid or obs.coredns_received_svid or obs.snapshot_job_received_svid:
        return _fail("U23", "U23_LAYER_POD_RECEIVED_SVID", f"layer pod received Stream SVID (cp={obs.control_plane_received_svid}, coredns={obs.coredns_received_svid}, snapshot={obs.snapshot_job_received_svid})", elapsed_ms=ms, stream_names=sn)
    if not obs.other_csi_driver_rejected_by_a8:
        return _fail("U23", "U23_A8_ALLOWED_OTHER_CSI_DRIVER", "rule A8 failed to refuse a non-csi.spiffe.io ephemeral CSI volume", elapsed_ms=ms, stream_names=sn)
    if not obs.writable_spiffe_csi_rejected_by_a8:
        return _fail("U23", "U23_A8_ALLOWED_WRITABLE_CSI", "rule A8 failed to refuse a writable (readOnly=false) csi.spiffe.io volume", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U23",
        f"synced workload obtained {obs.expected_spiffe_id} via read-only csi.spiffe.io; "
        "control-plane/CoreDNS/snapshot jobs excluded; rule A8 blocked other/writable CSI mounts",
        elapsed_ms=ms,
        stream_names=sn,
    )


def evaluate_u24(obs: U24Observation) -> ProbeResult:
    """Evaluates U24: controller SA & kernel K6 OIDC -> Git API auth without static PAT."""
    sn = (obs.stream_name,)
    ms = max(0, int(obs.elapsed_ms))

    if obs.used_static_pat:
        return _fail("U24", "U24_STATIC_PAT_USED", "Git API authentication used a static PAT instead of OIDC token exchange", elapsed_ms=ms, stream_names=sn)
    if not obs.oidc_token_exchange_ok:
        return _fail("U24", "U24_OIDC_EXCHANGE_FAILED", "controller SA token -> OIDC exchange for Git API credential failed", elapsed_ms=ms, stream_names=sn)
    if not (obs.check_status_posted and obs.gate_status_posted):
        return _fail("U24", "U24_STATUS_POST_FAILED", f"Git commit status POST failed (check={obs.check_status_posted}, gate={obs.gate_status_posted})", elapsed_ms=ms, stream_names=sn)
    expected = {f"{obs.status_context_prefix}/check", f"{obs.status_context_prefix}/gate"}
    missing = sorted(expected - set(obs.readback_contexts))
    if missing:
        return _fail("U24", "U24_STATUS_READBACK_MISSING", f"Git commit status readback missing context(s): {missing}", elapsed_ms=ms, stream_names=sn)
    if not obs.kernel_k6_oidc_read_ok:
        return _fail("U24", "U24_K6_OIDC_READ_FAILED", "kernel code fact reader (K6) OIDC authentication to git.apiUrl failed", elapsed_ms=ms, stream_names=sn)

    return _pass(
        "U24",
        f"controller SA->OIDC->Git status POST/readback ({sorted(expected)}) and kernel K6 OIDC read verified with zero static PAT",
        elapsed_ms=ms,
        stream_names=sn,
    )


# ---------------------------------------------------------------------------
# Optional clean delegation hook for U21 (owned by WS2c)
# ---------------------------------------------------------------------------


def run_u21_optional_hook(
    *,
    profile: ProbeProfile,
    dry_run: bool,
    context: Mapping[str, Any] | None = None,
) -> ProbeResult:
    """Delegates U21 to harness.probes.early.u21_gateway when present; otherwise skips cleanly."""
    start_ns = time.monotonic_ns()
    try:
        mod = importlib.import_module("harness.probes.early.u21_gateway")
    except ModuleNotFoundError as exc:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        # M8: Only treat missing u21_gateway itself as absent; missing transitive imports fail closed.
        if exc.name == "harness.probes.early.u21_gateway":
            return ProbeResult(
                fact_id="U21",
                status="NOT_RUN" if dry_run else "SKIPPED",
                elapsed_ms=elapsed_ms,
                stream_names=(),
                detail=(
                    "U21 is owned by WS2c (harness/probes/early/u21_gateway.py not present); "
                    "delegation hook ready when WS2c merges"
                ),
            )
        return _fail(
            "U21",
            "U21_DELEGATION_ERROR",
            f"u21_gateway module failed to import transitive dependency {exc.name!r}: {exc}",
            elapsed_ms=elapsed_ms,
            stream_names=(),
        )

    if profile == ProbeProfile.NAMESPACE_SANDBOX and not dry_run:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeResult(
            fact_id="U21",
            status="SKIPPED",
            elapsed_ms=elapsed_ms,
            stream_names=(),
            detail=EARLY_PROBE_SPEC_BY_ID["U21"].skip_reason_sandbox,
        )

    entrypoint = next(
        (getattr(mod, attr) for attr in ("run_u21_probe", "probe_u21", "run_probe") if callable(getattr(mod, attr, None))),
        None,
    )
    if entrypoint is None:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeResult(
            fact_id="U21",
            status="NOT_RUN" if dry_run else "SKIPPED",
            elapsed_ms=elapsed_ms,
            stream_names=(),
            detail="harness.probes.early.u21_gateway present without standard hook; run WS2c module directly",
        )

    try:
        sig = inspect.signature(entrypoint)
        available_kwargs: dict[str, Any] = {
            "profile": profile.value,
            "dry_run": dry_run,
            "context": dict(context or {}),
        }
        raw_result = entrypoint(**{k: v for k, v in available_kwargs.items() if k in sig.parameters})
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return _fail("U21", "U21_DELEGATION_ERROR", f"u21_gateway raised {type(exc).__name__}: {exc}", elapsed_ms=elapsed_ms, stream_names=())

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    if isinstance(raw_result, ProbeResult):
        return raw_result
    if isinstance(raw_result, EvidenceEntry):
        return ProbeResult(
            fact_id="U21",
            status=raw_result.status,
            elapsed_ms=raw_result.elapsed_ms,
            stream_names=raw_result.stream_names,
            failure_code="U21_DELEGATION_ERROR" if raw_result.status == "FAIL" else None,
            detail=raw_result.detail,
        )
    if isinstance(raw_result, Mapping):
        status = str(raw_result.get("status", "FAIL"))
        return ProbeResult(
            fact_id="U21",
            status=status,
            elapsed_ms=max(0, int(raw_result.get("elapsedMs", raw_result.get("elapsed_ms", elapsed_ms)))),
            stream_names=tuple(str(s) for s in (raw_result.get("streamNames") or raw_result.get("stream_names") or ())),
            failure_code=str(raw_result.get("failure_code", "U21_DELEGATION_ERROR")) if status == "FAIL" else None,
            detail=str(raw_result.get("detail", "delegated to u21_gateway")),
        )

    return _fail("U21", "U21_DELEGATION_ERROR", f"u21_gateway returned unexpected type {type(raw_result).__name__}", elapsed_ms=elapsed_ms, stream_names=())


# ---------------------------------------------------------------------------
# Subprocess, TLS/HTTPS, and real-chart rendering helpers
# ---------------------------------------------------------------------------


def default_command_runner(argv: Sequence[str], timeout_seconds: int = 120) -> CommandResult:
    """Executes an external command cleanly without shell interpolation."""
    try:
        proc = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout_seconds, check=False)
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)
    except FileNotFoundError:
        return CommandResult(127, "", f"executable not found: {argv[0]}")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"command timed out after {timeout_seconds}s: {' '.join(argv)}")


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection verifying TLS against an explicit SNI hostname over a local port-forward."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        server_hostname: str,
        context: ssl.SSLContext,
        timeout: float = 15.0,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)


def _find_free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_tcp_port(host: str, port: int, timeout_seconds: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def https_get_over_kubeconfig(
    kubeconfig_yaml: str,
    local_port: int,
    server_hostname: str,
    path: str,
    headers: Mapping[str, str],
    timeout_seconds: float = 15.0,
) -> HttpResponse:
    """Executes a TLS-verified HTTPS GET over a local port-forward using a kubeconfig's credentials."""
    doc = yaml.safe_load(kubeconfig_yaml)
    if not isinstance(doc, Mapping):
        raise ValueError("kubeconfig must be a mapping")
    cluster = doc["clusters"][0]["cluster"]
    user = doc["users"][0]["user"]

    ca_pem = base64.b64decode(cluster["certificate-authority-data"]).decode("utf-8")
    req_headers = dict(headers)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=ca_pem)

    with tempfile.TemporaryDirectory(prefix="ws2b-tls-") as tmpdir:
        if user.get("client-certificate-data") and user.get("client-key-data"):
            cert_path = Path(tmpdir) / "client.crt"
            key_path = Path(tmpdir) / "client.key"
            cert_path.write_bytes(base64.b64decode(user["client-certificate-data"]))
            key_path.write_bytes(base64.b64decode(user["client-key-data"]))
            key_path.chmod(0o600)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        elif user.get("token"):
            req_headers["Authorization"] = f"Bearer {user['token']}"

        conn = _SNIHTTPSConnection("127.0.0.1", local_port, server_hostname=server_hostname, context=ctx, timeout=timeout_seconds)
        try:
            conn.request("GET", path, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            return HttpResponse(status=resp.status, headers={k.lower(): v for k, v in resp.getheaders()}, body=body)
        finally:
            conn.close()


def _rewrite_kubeconfig_for_port_forward(kubeconfig_yaml: str, *, local_port: int, tls_server_name: str) -> str:
    doc = yaml.safe_load(kubeconfig_yaml)
    if not isinstance(doc, dict):
        raise ValueError("kubeconfig must be a mapping")
    for entry in doc.get("clusters") or []:
        if isinstance(entry, dict) and isinstance(entry.get("cluster"), dict):
            entry["cluster"]["server"] = f"https://127.0.0.1:{local_port}"
            entry["cluster"]["tls-server-name"] = tls_server_name
    return yaml.safe_dump(doc, sort_keys=False)


def _build_chart_render_values(
    *,
    stream_name: str,
    lifecycle: str,
    ring_defaults: Mapping[str, Any],
    enable_rewrite_hosts: bool,
    entry_domain: str | None = None,
) -> dict[str, Any]:
    """Builds universal chart-rendering values from charts/vcluster-values/ci/default-values.yaml + WS1a pins."""
    base = yaml.safe_load(CHART_CI_VALUES_PATH.read_text(encoding="utf-8"))
    imgs = ring_defaults["defaultRing"]["images"]
    ring0 = base["installation"]["rings"]["0"]
    ring0["images"] = {
        "vcluster": str(imgs["vcluster"]["ref"]),
        "kubernetes": str(imgs["kubernetes"]["ref"]),
        "coredns": str(imgs["coredns"]["ref"]),
    }
    if enable_rewrite_hosts:
        ring0["images"]["rewriteHosts"] = str(imgs["rewriteHosts"]["ref"])
    base["installation"]["sizes"]["small"]["controlPlane"]["storage"] = DEFAULT_SANDBOX_PVC_SIZE
    base["stream"]["name"] = stream_name
    base["stream"]["lifecycle"] = lifecycle
    if entry_domain:
        base["installation"]["entry"]["domain"] = entry_domain
    return base


def render_sandbox_vcluster_values(
    *,
    stream_name: str,
    namespace: str,
    lifecycle: str = "active",
    ring_defaults: Mapping[str, Any] | None = None,
    enable_rewrite_hosts: bool = False,
    runner: CommandRunner = default_command_runner,
    entry_domain: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Renders the real charts/vcluster-values Helm chart and adapts it minimally for namespace-sandbox (H3).

    Returns (raw_chart_values, sandbox_adapted_values) so U1 verifies the layer's own rendered chart.
    """
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    release_name = f"vc-{stream_name}"
    render_vals = _build_chart_render_values(
        stream_name=stream_name,
        lifecycle=lifecycle,
        ring_defaults=defaults,
        enable_rewrite_hosts=enable_rewrite_hosts,
        entry_domain=entry_domain,
    )
    with tempfile.TemporaryDirectory(prefix="ws2b-helm-vc-") as tmpdir:
        vf = Path(tmpdir) / "values.yaml"
        vf.write_text(yaml.safe_dump(render_vals, sort_keys=False), encoding="utf-8")
        res = runner(["helm", "template", release_name, str(VCLUSTER_VALUES_CHART_DIR), "-f", str(vf)], 30)
        if res.returncode != 0:
            raise RuntimeError(f"helm template charts/vcluster-values failed: {res.stderr.strip() or res.stdout.strip()}")
        raw_values = yaml.safe_load(res.stdout)
        if not isinstance(raw_values, dict):
            raise RuntimeError("charts/vcluster-values did not render a YAML mapping")

    adapted = copy.deepcopy(raw_values)
    server_url = f"https://{release_name}.{namespace}.svc:443"

    # Sandbox adaptation 1: remove cluster-scoped RBAC, scheduling classes, custom StorageClass,
    # cross-ns services, Gateway API TLSRoute CRD, and boundary-chart OIDC ConfigMap mounts.
    adapted["rbac"]["clusterRole"]["enabled"] = False
    adapted["sync"]["fromHost"]["runtimeClasses"]["enabled"] = False
    adapted["sync"]["fromHost"]["nodes"].pop("selector", None)
    adapted["sync"]["toHost"]["pods"].pop("priorityClassName", None)
    adapted["sync"]["toHost"]["pods"].pop("runtimeClassName", None)
    adapted["sync"]["toHost"]["pods"].pop("enforceTolerations", None)
    adapted["networking"]["replicateServices"] = {"fromHost": [], "toHost": []}
    adapted["controlPlane"]["tlsRoute"] = {"enabled": False}

    sts = adapted["controlPlane"]["statefulSet"]
    sts.pop("scheduling", None)
    persistence = sts["persistence"]
    pvc = persistence["volumeClaim"]
    pvc.pop("storageClass", None)
    pvc["retentionPolicy"] = "Delete"
    if isinstance(persistence.get("addVolumes"), list):
        kept_vols = [v for v in persistence["addVolumes"] if not (isinstance(v, Mapping) and v.get("name") == "oidc-auth")]
        if kept_vols:
            persistence["addVolumes"] = kept_vols
        else:
            persistence.pop("addVolumes", None)
    if isinstance(persistence.get("addVolumeMounts"), list):
        kept_mounts = [m for m in persistence["addVolumeMounts"] if not (isinstance(m, Mapping) and m.get("name") == "oidc-auth")]
        if kept_mounts:
            persistence["addVolumeMounts"] = kept_mounts
        else:
            persistence.pop("addVolumeMounts", None)
    # Sandbox CPU limit headroom (Vorschlag: 500m vs chart default 300m) for faster k3s startup.
    sts["resources"]["limits"]["cpu"] = "500m"

    # Sandbox adaptation 2: point exported Secrets to the sandbox namespace.
    for sec in adapted["exportKubeConfig"]["additionalSecrets"]:
        sec["namespace"] = namespace
        sec["server"] = server_url

    # Sandbox adaptation 3: rewrite proxy.extraSANs to the sandbox namespace host and drop
    # boundary-chart --authentication-config when oidc-auth ConfigMap is absent in the sandbox.
    adapted["controlPlane"]["proxy"] = {"extraSANs": [f"{release_name}.{namespace}.svc"]}
    extra_args = [
        arg
        for arg in (adapted["controlPlane"]["distro"]["k8s"]["apiServer"].get("extraArgs") or [])
        if not (isinstance(arg, str) and arg.startswith("--authentication-config="))
    ]
    if not any(isinstance(arg, str) and arg.startswith("--api-audiences=") for arg in extra_args):
        custom_iss = ""
        for arg in extra_args:
            if isinstance(arg, str) and arg.startswith("--service-account-issuer="):
                custom_iss = arg.split("=", 1)[1]
                break
        audiences = [
            a
            for a in (
                custom_iss,
                "https://kubernetes.default.svc.cluster.local",
                "https://kubernetes.default.svc",
                "https://kubernetes.default",
            )
            if a
        ]
        extra_args.append(f"--api-audiences={','.join(audiences)}")
    adapted["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"] = extra_args

    return raw_values, adapted


def render_sandbox_boundary_coredns(
    *,
    stream_name: str,
    namespace: str,
    ring_defaults: Mapping[str, Any] | None = None,
    runner: CommandRunner = default_command_runner,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Renders the real charts/boundary CoreDNS Deployment + Service and returns (pod_for_u7, service_for_u3) (H3)."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    release_name = f"vc-{stream_name}"
    render_vals = _build_chart_render_values(
        stream_name=stream_name,
        lifecycle="active",
        ring_defaults=defaults,
        enable_rewrite_hosts=False,
    )
    with tempfile.TemporaryDirectory(prefix="ws2b-helm-bd-") as tmpdir:
        vf = Path(tmpdir) / "values.yaml"
        vf.write_text(yaml.safe_dump(render_vals, sort_keys=False), encoding="utf-8")
        res = runner(
            ["helm", "template", f"bd-{stream_name}", str(BOUNDARY_CHART_DIR), "-s", "templates/coredns.yaml", "-f", str(vf)],
            30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"helm template charts/boundary coredns.yaml failed: {res.stderr.strip() or res.stdout.strip()}")
        docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]

    dep = next((d for d in docs if d.get("kind") == "Deployment"), None)
    svc = next((d for d in docs if d.get("kind") == "Service"), None)
    if dep is None or svc is None:
        raise RuntimeError("charts/boundary templates/coredns.yaml did not render Deployment and Service")

    pod_spec = copy.deepcopy(dep["spec"]["template"]["spec"])
    pod_spec.pop("priorityClassName", None)
    pod_spec.pop("nodeSelector", None)
    pod_obj = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{release_name}-coredns-u7-dryrun",
            "namespace": namespace,
            "labels": copy.deepcopy(dep["spec"]["template"]["metadata"].get("labels") or {}),
        },
        "spec": pod_spec,
    }
    svc_obj = copy.deepcopy(svc)
    svc_obj["metadata"]["namespace"] = namespace
    return pod_obj, svc_obj


def _build_u3_virtual_pod(*, name: str, alpine_ref: str, extra_labels: Mapping[str, str] | None = None) -> dict[str, Any]:
    labels = {"app": "ws2b-u3-probe"}
    if extra_labels:
        labels.update(extra_labels)
    # Bounded sandbox workload pod resources & non-root UID (Vorschlag).
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "default", "labels": labels},
        "spec": {
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 5,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": DEFAULT_U3_PROBE_UID,
                "runAsGroup": DEFAULT_U3_PROBE_UID,
                "fsGroup": DEFAULT_U3_PROBE_UID,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "probe",
                    "image": alpine_ref,
                    "command": ["sh", "-c", "sleep 180"],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "runAsNonRoot": True,
                        "runAsUser": DEFAULT_U3_PROBE_UID,
                        "runAsGroup": DEFAULT_U3_PROBE_UID,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "resources": {
                        "requests": {"cpu": "20m", "memory": "32Mi"},
                        "limits": {"cpu": "50m", "memory": "64Mi"},
                    },
                }
            ],
        },
    }


def _want(fact_filter: set[str] | None, fact_id: str) -> bool:
    return fact_filter is None or fact_id in fact_filter


def is_sandbox_object_owned_by_run(
    obj: ClusterResource,
    *,
    release_name: str,
    baseline: Mapping[tuple[str, str], ClusterResource],
) -> bool:
    """Returns True ONLY for objects created by and belonging to this specific probe release (B2)."""
    if (obj.kind, obj.name) in baseline:
        return False
    labels = obj.labels
    if (
        labels.get("release") == release_name
        or labels.get("app.kubernetes.io/instance") == release_name
        or labels.get(VCLUSTER_MARKER_LABEL) == release_name
    ):
        return True
    name = obj.name
    return (
        name == release_name
        or name.startswith(f"{release_name}-")
        or name == f"vc-{release_name}"
        or name.startswith(f"vc-{release_name}-")
        or name == f"data-{release_name}-0"
        or name == f"kube-dns-x-kube-system-x-{release_name}"
        or name.startswith(f"sh.helm.release.v1.{release_name}.")
        or name.startswith(f"vcluster-{release_name}-")
        or name.endswith(f"-x-{release_name}")
    )


# ---------------------------------------------------------------------------
# Live Namespace-Sandbox Executor (k3s + vCluster 0.37.7 in <namespace>)
# ---------------------------------------------------------------------------


class NamespaceSandboxExecutor:
    """Runs real empirical early probes (U1-U4, U6, U7) inside an isolated namespace sandbox."""

    def __init__(
        self,
        *,
        namespace: str,
        kube_context: str | None = None,
        runner: CommandRunner = default_command_runner,
        port_forward_factory: PortForwardFactory | None = None,
        https_getter: KubeconfigHttpsGetter = https_get_over_kubeconfig,
        timeout_seconds: int = DEFAULT_SANDBOX_TIMEOUT_SECONDS,
        test_rewrite_hosts: bool = False,
        ring_defaults: Mapping[str, Any] | None = None,
    ) -> None:
        self.namespace = validate_sandbox_namespace(namespace)
        self.kube_context = kube_context
        self.runner = runner
        self._port_forward_factory = port_forward_factory
        self._https_getter = https_getter
        self.timeout_seconds = max(30, int(timeout_seconds))
        self.test_rewrite_hosts = bool(test_rewrite_hosts)
        self.ring_defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()

    def _kubectl_base(self) -> list[str]:
        return ["kubectl", "--context", self.kube_context] if self.kube_context else ["kubectl"]

    def _vcluster_base(self) -> list[str]:
        return ["vcluster", "--context", self.kube_context] if self.kube_context else ["vcluster"]

    def _snapshot_namespace(self) -> tuple[dict[tuple[str, str], ClusterResource], list[str]]:
        items: dict[tuple[str, str], ClusterResource] = {}
        errors: list[str] = []
        for kind, plural in SANDBOX_AUDIT_KINDS:
            res = self.runner(self._kubectl_base() + ["get", plural, "-n", self.namespace, "-o", "json"], 30)
            if res.returncode != 0:
                errors.append(f"kubectl get {plural} -n {self.namespace}: {res.stderr.strip() or res.stdout.strip()}")
                continue
            try:
                payload = json.loads(res.stdout)
            except json.JSONDecodeError as exc:
                errors.append(f"invalid JSON listing {plural}: {exc}")
                continue
            for raw in payload.get("items") or []:
                if isinstance(raw, Mapping):
                    obj = ClusterResource.from_k8s_dict(raw, kind, "namespaced")
                    items[(obj.kind, obj.name)] = obj
        return items, errors

    def _get_json(self, *args: str) -> tuple[dict[str, Any] | None, str]:
        res = self.runner(self._kubectl_base() + list(args) + ["-o", "json"], 30)
        if res.returncode != 0:
            return None, res.stderr.strip() or res.stdout.strip()
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            return None, f"invalid JSON: {exc}"
        return (data if isinstance(data, dict) else None), res.stderr

    def _wait_for_pod_ready(self, pod_name: str, timeout_seconds: int) -> tuple[dict[str, Any] | None, bool, str]:
        deadline = time.monotonic() + timeout_seconds
        last_err = ""
        while time.monotonic() < deadline:
            pod, err = self._get_json("get", "pod", pod_name, "-n", self.namespace)
            if pod is not None:
                conds = (pod.get("status") or {}).get("conditions") or []
                if any(isinstance(c, Mapping) and c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
                    return pod, True, ""
                last_err = f"pod {pod_name} phase={(pod.get('status') or {}).get('phase', 'Unknown')}"
            else:
                last_err = err
            time.sleep(2.0)
        pod, _ = self._get_json("get", "pod", pod_name, "-n", self.namespace)
        return pod, False, last_err

    def _wait_for_pod_absent(self, pod_name: str, timeout_seconds: int) -> bool:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            res = self.runner(
                self._kubectl_base() + ["get", "pod", pod_name, "-n", self.namespace, "--ignore-not-found", "-o", "name"],
                20,
            )
            if res.returncode == 0 and not res.stdout.strip():
                return True
            time.sleep(1.5)
        return False

    def _wait_for_secret_kubeconfig(self, secret_name: str, timeout_seconds: int = 45) -> str | None:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            sec, _ = self._get_json("get", "secret", secret_name, "-n", self.namespace)
            if sec is not None:
                raw_b64 = (sec.get("data") or {}).get("config")
                if isinstance(raw_b64, str) and raw_b64.strip():
                    return base64.b64decode(raw_b64).decode("utf-8")
            time.sleep(1.5)
        return None

    def _start_port_forward(self, release_name: str) -> tuple[Any, int]:
        if self._port_forward_factory is not None:
            return self._port_forward_factory(release_name)
        local_port = _find_free_local_port()
        cmd = self._kubectl_base() + ["port-forward", "-n", self.namespace, f"svc/{release_name}", f"{local_port}:443"]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if not _wait_for_tcp_port("127.0.0.1", local_port, timeout_seconds=20.0):
            proc.terminate()
            try:
                _, stderr_out = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_out = proc.communicate()
            raise RuntimeError(f"port-forward to svc/{release_name} failed: {stderr_out.strip()}")
        return proc, local_port

    def _stop_port_forward(self, proc: Any) -> None:
        if proc is None:
            return
        try:
            if hasattr(proc, "poll") and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            elif hasattr(proc, "close"):
                proc.close()
        finally:
            stderr_pipe = getattr(proc, "stderr", None)
            if stderr_pipe is not None and hasattr(stderr_pipe, "close"):
                try:
                    stderr_pipe.close()
                except OSError:
                    pass

    def _cleanup_sandbox(
        self,
        *,
        release_name: str,
        stream_name: str,
        pr_number: int,
        baseline: Mapping[tuple[str, str], ClusterResource],
    ) -> TeardownAuditResult:
        """Deletes and leak-audits ONLY resources owned by this specific probe release (B2)."""
        td_start = time.monotonic_ns()
        stages: list[str] = []
        scan_errors: list[str] = []

        del_res = self.runner(
            self._vcluster_base()
            + [
                "delete",
                release_name,
                "-n",
                self.namespace,
                "--auto-delete-namespace=false",
                "--delete-namespace=false",
                "--delete-context=true",
                "--ignore-not-found",
                "--wait=true",
            ],
            120,
        )
        if del_res.returncode == 0:
            stages.append("vcluster-delete")
        else:
            stages.append("vcluster-delete-failed")
            scan_errors.append(f"vcluster delete rc={del_res.returncode}: {(del_res.stderr or del_res.stdout).strip()[:200]}")

        # Delete ONLY owned residual objects created by this run.
        current_after_vc, snap_errs = self._snapshot_namespace()
        scan_errors.extend(snap_errs)
        owned_residual = [
            obj for obj in current_after_vc.values()
            if is_sandbox_object_owned_by_run(obj, release_name=release_name, baseline=baseline)
        ]
        for kind, plural in SANDBOX_AUDIT_KINDS:
            names = [obj.name for obj in owned_residual if obj.kind == kind]
            if names:
                self.runner(
                    self._kubectl_base()
                    + ["delete", plural, *names, "-n", self.namespace, "--ignore-not-found", "--wait=true", "--timeout=60s"],
                    90,
                )
        stages.append("owned-residual-cleanup")

        # Audit ONLY owned objects; ignore unrelated objects in the namespace.
        deadline = time.monotonic() + 45.0
        leaked_objs: list[LeakedObject] = []
        final_scan_errors: list[str] = []
        while True:
            final_items, final_scan_errors = self._snapshot_namespace()
            owned_left = [
                obj for obj in sorted(final_items.values(), key=lambda x: (x.kind, x.name))
                if is_sandbox_object_owned_by_run(obj, release_name=release_name, baseline=baseline)
            ]
            leaked_objs = [
                LeakedObject(
                    kind=obj.kind,
                    name=obj.name,
                    namespace=obj.namespace,
                    scope="namespaced",
                    reason=f"leftover owned resource created during sandbox probe for {release_name}",
                )
                for obj in owned_left
            ]
            if (not leaked_objs and not final_scan_errors) or time.monotonic() >= deadline:
                break
            time.sleep(2.0)
        scan_errors.extend(final_scan_errors)
        stages.append("post-teardown-owned-leak-audit")

        elapsed_ms = int((time.monotonic_ns() - td_start) // 1_000_000)
        return TeardownAuditResult(
            ok=len(leaked_objs) == 0 and len(scan_errors) == 0,
            pr_number=pr_number,
            streams=(stream_name,),
            stages_completed=tuple(stages),
            leaked_objects=tuple(leaked_objs),
            scan_errors=tuple(scan_errors),
            elapsed_ms=elapsed_ms,
        )

    def execute(
        self,
        *,
        selected_facts: Sequence[str] | None = None,
        include_u21: bool = True,
        pr_number: int = 10,
    ) -> tuple[list[ProbeResult], TeardownAuditResult, tuple[str, ...]]:
        """Executes sandbox-feasible early probes live against rendered repo charts and cleans up unconditionally."""
        fact_filter = set(selected_facts) if selected_facts is not None else None
        suffix = uuid.uuid4().hex[:6]
        stream_name = f"ws2b-{suffix}"
        release_name = f"vc-{stream_name}"
        cp_pod_name = f"{release_name}-0"
        expected_server = f"https://{release_name}.{self.namespace}.svc:443"
        pinned_chart_ver = str(self.ring_defaults["vclusterChart"]["version"])
        alpine_ref = str(self.ring_defaults["defaultRing"]["images"]["rewriteHosts"]["ref"])

        baseline, baseline_errors = self._snapshot_namespace()
        if baseline_errors:
            td = TeardownAuditResult(
                ok=False,
                pr_number=pr_number,
                streams=(stream_name,),
                stages_completed=("baseline-snapshot-failed",),
                leaked_objects=(),
                scan_errors=tuple(baseline_errors),
                elapsed_ms=0,
            )
            return (
                [_fail("U1", "U1_NOT_READY", f"baseline snapshot failed: {'; '.join(baseline_errors)}", elapsed_ms=0, stream_names=(stream_name,))],
                td,
                (stream_name,),
            )

        results_by_id: dict[str, ProbeResult] = {}
        pf_proc: Any = None
        psa_warnings: list[str] = []
        cp_pod_json: dict[str, Any] = {}
        access_kc_yaml: str | None = None
        rewrite_hosts_init_container: Mapping[str, Any] | None = None
        runtime_error: str | None = None

        try:
            raw_chart_values, values_awake = render_sandbox_vcluster_values(
                stream_name=stream_name,
                namespace=self.namespace,
                lifecycle="active",
                ring_defaults=self.ring_defaults,
                enable_rewrite_hosts=self.test_rewrite_hosts,
                runner=self.runner,
            )
            _, values_sleep = render_sandbox_vcluster_values(
                stream_name=stream_name,
                namespace=self.namespace,
                lifecycle="sleeping",
                ring_defaults=self.ring_defaults,
                enable_rewrite_hosts=self.test_rewrite_hosts,
                runner=self.runner,
            )
            coredns_pod, coredns_svc = render_sandbox_boundary_coredns(
                stream_name=stream_name,
                namespace=self.namespace,
                ring_defaults=self.ring_defaults,
                runner=self.runner,
            )

            with tempfile.TemporaryDirectory(prefix="ws2b-sandbox-") as tmpdir:
                tmp = Path(tmpdir)
                awake_file = tmp / "values-awake.yaml"
                sleep_file = tmp / "values-sleep.yaml"
                awake_file.write_text(yaml.safe_dump(values_awake, sort_keys=False), encoding="utf-8")
                sleep_file.write_text(yaml.safe_dump(values_sleep, sort_keys=False), encoding="utf-8")

                # --- U1: Boot pinned OSS vCluster using real rendered charts/vcluster-values ---
                u1_start = time.monotonic_ns()
                create_res = self.runner(
                    self._vcluster_base()
                    + [
                        "create",
                        release_name,
                        "-n",
                        self.namespace,
                        "--connect=false",
                        "--create-namespace=false",
                        "--add=false",
                        "--background-proxy=false",
                        "--driver=helm",
                        "--chart-version",
                        pinned_chart_ver,
                        "-f",
                        str(awake_file),
                    ],
                    self.timeout_seconds,
                )
                for line in (create_res.stderr + "\n" + create_res.stdout).splitlines():
                    if "podsecurity" in line.lower() and "warning" in line.lower():
                        psa_warnings.append(line.strip())

                cp_ready = False
                cp_logs = ""
                if create_res.returncode == 0:
                    pod_obj, cp_ready, _ = self._wait_for_pod_ready(cp_pod_name, self.timeout_seconds)
                    if pod_obj is not None:
                        cp_pod_json = pod_obj
                    # Fetch full boot logs (capped at 1 MiB) so early licence errors are never missed.
                    logs_res = self.runner(
                        self._kubectl_base() + ["logs", cp_pod_name, "-n", self.namespace, "--limit-bytes=1048576"],
                        30,
                    )
                    cp_logs = logs_res.stdout + "\n" + logs_res.stderr
                else:
                    cp_logs = create_res.stderr + "\n" + create_res.stdout

                deployed_ver = _extract_vcluster_version_from_pod(cp_pod_json)
                u1_elapsed = int((time.monotonic_ns() - u1_start) // 1_000_000)
                results_by_id["U1"] = evaluate_u1(
                    U1Observation(
                        vcluster_version=deployed_ver,
                        values=raw_chart_values,
                        control_plane_pod=cp_pod_json,
                        ready=cp_ready,
                        boot_elapsed_ms=u1_elapsed,
                        logs=cp_logs,
                        expected_images={
                            "vcluster": str(self.ring_defaults["defaultRing"]["images"]["vcluster"]["ref"]),
                            "kubernetes": str(self.ring_defaults["defaultRing"]["images"]["kubernetes"]["ref"]),
                        },
                        stream_name=stream_name,
                    ),
                    ring_defaults=self.ring_defaults,
                )

                if cp_ready:
                    pf_proc, local_port = self._start_port_forward(release_name)
                    sni_host = f"{release_name}.{self.namespace}.svc"

                    # --- U6: Exported kubeconfig Secrets ---
                    u6_start = time.monotonic_ns()
                    access_kc_yaml = self._wait_for_secret_kubeconfig(f"{release_name}-access", 45)
                    coredns_kc_yaml = self._wait_for_secret_kubeconfig(f"{release_name}-coredns", 45)

                    access_can_list_ns = False
                    dns_can_list_svc = False
                    dns_can_list_ep = False
                    dns_can_create_pods = True
                    dns_can_get_secrets = True
                    dns_bound_role: str | None = None
                    u6_error = ""
                    access_kc_file = tmp / "access.kubeconfig"
                    coredns_kc_file = tmp / "coredns.kubeconfig"

                    if access_kc_yaml:
                        access_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        access_kc_file.chmod(0o600)
                        ns_res = self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "get", "namespaces", "-o", "json"], 30)
                        access_can_list_ns = ns_res.returncode == 0
                        if not access_can_list_ns:
                            u6_error = (ns_res.stderr or ns_res.stdout).strip()[:300]
                        crb_res = self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "get", "clusterrolebindings", "-o", "json"], 30)
                        if crb_res.returncode == 0:
                            try:
                                parsed_crb = json.loads(crb_res.stdout)
                                if isinstance(parsed_crb, Mapping):
                                    for crb in parsed_crb.get("items") or []:
                                        if isinstance(crb, Mapping) and any(
                                            isinstance(s, Mapping)
                                            and s.get("kind") == "ServiceAccount"
                                            and s.get("name") == "coredns"
                                            and s.get("namespace") == "kube-system"
                                            for s in (crb.get("subjects") or [])
                                        ):
                                            dns_bound_role = str((crb.get("roleRef") or {}).get("name", ""))
                                            break
                            except json.JSONDecodeError:
                                dns_bound_role = None

                    if coredns_kc_yaml:
                        coredns_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(coredns_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        coredns_kc_file.chmod(0o600)

                        def _can_i(verb: str, resource: str) -> tuple[bool | None, str]:
                            r = self.runner(
                                ["kubectl", "--kubeconfig", str(coredns_kc_file), "auth", "can-i", verb, resource, "--all-namespaces"],
                                20,
                            )
                            lines = [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
                            ans = lines[-1] if lines else ""
                            diag = f"{verb} {resource}: rc={r.returncode} out={r.stdout.strip()!r} err={r.stderr.strip()[:120]!r}"
                            if ans == "yes" and r.returncode == 0:
                                return True, diag
                            if ans == "no":
                                return False, diag
                            return None, diag

                        svc_ans, d1 = _can_i("list", "services")
                        ep_ans, d2 = _can_i("list", "endpoints")
                        pod_ans, _ = _can_i("create", "pods")
                        sec_ans, _ = _can_i("get", "secrets")
                        dns_can_list_svc = svc_ans is True
                        dns_can_list_ep = ep_ans is True
                        dns_can_create_pods = pod_ans is not False
                        dns_can_get_secrets = sec_ans is not False
                        if not (dns_can_list_svc and dns_can_list_ep) and not u6_error:
                            u6_error = f"{d1}; {d2}; boundRole={dns_bound_role!r}"

                    u6_elapsed = int((time.monotonic_ns() - u6_start) // 1_000_000)
                    results_by_id["U6"] = evaluate_u6(
                        U6Observation(
                            access_secret_name=f"{release_name}-access",
                            coredns_secret_name=f"{release_name}-coredns",
                            expected_server_url=expected_server,
                            access_kubeconfig_yaml=access_kc_yaml,
                            coredns_kubeconfig_yaml=coredns_kc_yaml,
                            access_can_list_namespaces=access_can_list_ns,
                            coredns_can_list_services=dns_can_list_svc,
                            coredns_can_list_endpoints=dns_can_list_ep,
                            coredns_can_create_pods=dns_can_create_pods,
                            coredns_can_get_secrets=dns_can_get_secrets,
                            coredns_bound_cluster_role=dns_bound_role,
                            elapsed_ms=u6_elapsed,
                            stream_name=stream_name,
                            error_detail=u6_error,
                        )
                    )

                    # --- U4: /openid/v1/jwks public keys only ---
                    if _want(fact_filter, "U4"):
                        u4_start = time.monotonic_ns()
                        accept_hdr = "application/jwk-set+json, application/json;q=0.9"
                        jwks_status = 0
                        jwks_payload: Mapping[str, Any] | None = None
                        u4_error = ""
                        if access_kc_yaml:
                            try:
                                http_resp = self._https_getter(
                                    access_kc_yaml, local_port, sni_host, "/openid/v1/jwks", {"Accept": accept_hdr}
                                )
                                jwks_status = http_resp.status
                                if http_resp.status == 200:
                                    parsed = json.loads(http_resp.body)
                                    if isinstance(parsed, Mapping):
                                        jwks_payload = parsed
                                else:
                                    u4_error = http_resp.body.strip()[:200]
                            except Exception as exc:  # noqa: BLE001
                                u4_error = f"{type(exc).__name__}: {exc}"
                        results_by_id["U4"] = evaluate_u4(
                            U4Observation(
                                http_status=jwks_status,
                                accept_header_sent=accept_hdr,
                                jwks_payload=jwks_payload,
                                read_signing_key_secret=False,
                                elapsed_ms=int((time.monotonic_ns() - u4_start) // 1_000_000),
                                stream_name=stream_name,
                                error_detail=u4_error,
                            )
                        )

                    # --- U3: Synced pod labels & tenant admin anti-spoofing ---
                    if _want(fact_filter, "U3") or (_want(fact_filter, "U7") and self.test_rewrite_hosts):
                        u3_start = time.monotonic_ns()
                        synced_normal_host_pod: dict[str, Any] = {}
                        tampered_host_labels: dict[str, str] = {}
                        if access_kc_yaml and access_can_list_ns:
                            dns_svc_file = tmp / "coredns-svc.yaml"
                            dns_svc_file.write_text(yaml.safe_dump(coredns_svc, sort_keys=False), encoding="utf-8")
                            self.runner(self._kubectl_base() + ["apply", "-n", self.namespace, "-f", str(dns_svc_file)], 30)

                            normal_pod_file = tmp / "u3-normal.yaml"
                            spoof_pod_file = tmp / "u3-spoof.yaml"
                            normal_pod_doc = _build_u3_virtual_pod(name="u3-normal", alpine_ref=alpine_ref)
                            if self.test_rewrite_hosts:
                                # vCluster 0.37.7 injects the vcluster-rewrite-hosts initContainer on pods
                                # declaring spec.hostname/spec.subdomain (empirically verified in U7).
                                normal_pod_doc["spec"]["hostname"] = "u3-rw"
                                normal_pod_doc["spec"]["subdomain"] = "u3-rw-svc"
                            normal_pod_file.write_text(
                                yaml.safe_dump(normal_pod_doc),
                                encoding="utf-8",
                            )
                            spoof_pod_file.write_text(
                                yaml.safe_dump(
                                    _build_u3_virtual_pod(
                                        name="u3-spoof",
                                        alpine_ref=alpine_ref,
                                        extra_labels={
                                            VCLUSTER_MARKER_LABEL: "forged-vc",
                                            VCLUSTER_NAMESPACE_LABEL: "kube-system",
                                        },
                                    )
                                ),
                                encoding="utf-8",
                            )
                            self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "apply", "-f", str(normal_pod_file)], 30)
                            self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "apply", "-f", str(spoof_pod_file)], 30)

                            normal_host_name = f"u3-normal-x-default-x-{release_name}"
                            spoof_host_name = f"u3-spoof-x-default-x-{release_name}"
                            deadline = time.monotonic() + 60.0
                            while time.monotonic() < deadline:
                                n_pod, _ = self._get_json("get", "pod", normal_host_name, "-n", self.namespace)
                                s_pod, _ = self._get_json("get", "pod", spoof_host_name, "-n", self.namespace)
                                if n_pod is not None and s_pod is not None:
                                    synced_normal_host_pod = n_pod
                                    break
                                time.sleep(1.5)

                            ow_res = self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(access_kc_file),
                                    "label",
                                    "pod",
                                    "u3-spoof",
                                    "-n",
                                    "default",
                                    f"{VCLUSTER_MARKER_LABEL}=evil-tamper",
                                    f"{VCLUSTER_NAMESPACE_LABEL}=evil-ns",
                                    "--overwrite",
                                ],
                                20,
                            )
                            ow_ok = ow_res.returncode == 0 or "forbidden" in ow_res.stderr.lower() or "denied" in ow_res.stderr.lower()
                            if ow_ok:
                                time.sleep(2.5)
                                s_pod_after, _ = self._get_json("get", "pod", spoof_host_name, "-n", self.namespace)
                                if s_pod_after is not None:
                                    tampered_host_labels = {
                                        str(k): str(v) for k, v in ((s_pod_after.get("metadata") or {}).get("labels") or {}).items()
                                    }
                                else:
                                    tampered_host_labels = {}
                            else:
                                tampered_host_labels = {}

                            # Also test attempting to REMOVE syncer labels from inside the virtual cluster.
                            if (
                                tampered_host_labels.get(VCLUSTER_MARKER_LABEL) == release_name
                                and tampered_host_labels.get(VCLUSTER_NAMESPACE_LABEL) == "default"
                            ):
                                rm_res = self.runner(
                                    [
                                        "kubectl",
                                        "--kubeconfig",
                                        str(access_kc_file),
                                        "label",
                                        "pod",
                                        "u3-spoof",
                                        "-n",
                                        "default",
                                        f"{VCLUSTER_MARKER_LABEL}-",
                                        f"{VCLUSTER_NAMESPACE_LABEL}-",
                                    ],
                                    20,
                                )
                                rm_ok = rm_res.returncode == 0 or "forbidden" in rm_res.stderr.lower() or "denied" in rm_res.stderr.lower()
                                if rm_ok:
                                    time.sleep(2.5)
                                    s_pod_removed, _ = self._get_json("get", "pod", spoof_host_name, "-n", self.namespace)
                                    if s_pod_removed is not None:
                                        tampered_host_labels = {
                                            str(k): str(v)
                                            for k, v in ((s_pod_removed.get("metadata") or {}).get("labels") or {}).items()
                                        }
                                    else:
                                        tampered_host_labels = {}
                                else:
                                    tampered_host_labels = {}

                            if self.test_rewrite_hosts and synced_normal_host_pod:
                                for ic in (synced_normal_host_pod.get("spec") or {}).get("initContainers") or []:
                                    if isinstance(ic, Mapping) and ic.get("name") == "vcluster-rewrite-hosts":
                                        rewrite_hosts_init_container = ic
                                        break

                            self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(access_kc_file),
                                    "delete",
                                    "pod",
                                    "u3-normal",
                                    "u3-spoof",
                                    "-n",
                                    "default",
                                    "--ignore-not-found",
                                    "--wait=false",
                                ],
                                30,
                            )
                            self._wait_for_pod_absent(normal_host_name, 30)
                            self._wait_for_pod_absent(spoof_host_name, 30)

                        results_by_id["U3"] = evaluate_u3(
                            U3Observation(
                                release_name=release_name,
                                synced_pod=synced_normal_host_pod,
                                expected_virtual_namespace="default",
                                layer_owned_pods=(cp_pod_json,) if cp_pod_json else (),
                                tampered_virtual_pod_host_labels=tampered_host_labels,
                                spoof_attempt_virtual_namespace="default",
                                stream_name=stream_name,
                            ),
                            elapsed_ms=int((time.monotonic_ns() - u3_start) // 1_000_000),
                        )

                    # --- U7: Restricted PSS audit on live control plane + rendered charts/boundary CoreDNS ---
                    if _want(fact_filter, "U7"):
                        u7_start = time.monotonic_ns()
                        coredns_file = tmp / "coredns-u7-dryrun.yaml"
                        coredns_file.write_text(yaml.safe_dump(coredns_pod, sort_keys=False), encoding="utf-8")
                        dry_res = self.runner(
                            self._kubectl_base() + ["apply", "--dry-run=server", "-n", self.namespace, "-f", str(coredns_file)],
                            30,
                        )
                        for line in (dry_res.stderr + "\n" + dry_res.stdout).splitlines():
                            if "podsecurity" in line.lower() and ("warning" in line.lower() or "violates" in line.lower()):
                                psa_warnings.append(line.strip())
                        if dry_res.returncode != 0 and not any("podsecurity" in w.lower() and "restricted" in w.lower() for w in psa_warnings):
                            psa_warnings.append(
                                f"PodSecurity restricted dry-run failed (rc={dry_res.returncode}): {(dry_res.stderr or dry_res.stdout).strip()[:200]}"
                            )
                        results_by_id["U7"] = evaluate_u7(
                            U7Observation(
                                control_plane_pod=cp_pod_json,
                                coredns_pod=coredns_pod,
                                rewrite_hosts_enabled=self.test_rewrite_hosts,
                                rewrite_hosts_init_container=rewrite_hosts_init_container,
                                api_server_psa_warnings=tuple(psa_warnings),
                                elapsed_ms=int((time.monotonic_ns() - u7_start) // 1_000_000),
                                stream_name=stream_name,
                            )
                        )

                    # --- U2: Sleep (replicas=0), PVC preservation, wake (replicas=1), and virtual state survival (M5) ---
                    if _want(fact_filter, "U2"):
                        sentinel_val = f"u2-sentinel-{suffix}"
                        if access_kc_yaml and access_can_list_ns:
                            self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(access_kc_file),
                                    "create",
                                    "configmap",
                                    "u2-state-sentinel",
                                    "-n",
                                    "default",
                                    f"--from-literal=sentinel={sentinel_val}",
                                ],
                                20,
                            )

                        self._stop_port_forward(pf_proc)
                        pf_proc = None

                        sleep_start = time.monotonic_ns()
                        down_res = self.runner(
                            self._vcluster_base()
                            + [
                                "create",
                                release_name,
                                "-n",
                                self.namespace,
                                "--upgrade",
                                "--connect=false",
                                "--create-namespace=false",
                                "--add=false",
                                "--background-proxy=false",
                                "--driver=helm",
                                "--chart-version",
                                pinned_chart_ver,
                                "-f",
                                str(sleep_file),
                            ],
                            self.timeout_seconds,
                        )
                        scale_down_ok = down_res.returncode == 0
                        sleep_spec_replicas = -1
                        sleep_ready_pods = -1
                        pvc_bound_sleep = False
                        if scale_down_ok:
                            pod_gone = self._wait_for_pod_absent(cp_pod_name, 90)
                            sts_obj, _ = self._get_json("get", "statefulset", release_name, "-n", self.namespace)
                            if sts_obj is not None:
                                sleep_spec_replicas = int((sts_obj.get("spec") or {}).get("replicas", -1))
                                sleep_ready_pods = int((sts_obj.get("status") or {}).get("readyReplicas") or 0)
                            if not pod_gone and sleep_ready_pods == 0:
                                sleep_ready_pods = 1
                            pvc_obj, _ = self._get_json("get", "pvc", f"data-{cp_pod_name}", "-n", self.namespace)
                            pvc_bound_sleep = pvc_obj is not None and (pvc_obj.get("status") or {}).get("phase") == "Bound"
                        sleep_elapsed_ms = int((time.monotonic_ns() - sleep_start) // 1_000_000)

                        wake_start = time.monotonic_ns()
                        up_res = self.runner(
                            self._vcluster_base()
                            + [
                                "create",
                                release_name,
                                "-n",
                                self.namespace,
                                "--upgrade",
                                "--connect=false",
                                "--create-namespace=false",
                                "--add=false",
                                "--background-proxy=false",
                                "--driver=helm",
                                "--chart-version",
                                pinned_chart_ver,
                                "-f",
                                str(awake_file),
                            ],
                            self.timeout_seconds,
                        )
                        scale_up_ok = up_res.returncode == 0
                        woken_ready_pods = 0
                        api_reachable_after_wake = False
                        pvc_bound_wake = False
                        state_survived = False
                        if scale_up_ok:
                            _, woken_ok, _ = self._wait_for_pod_ready(cp_pod_name, self.timeout_seconds)
                            if woken_ok:
                                sts_after, _ = self._get_json("get", "statefulset", release_name, "-n", self.namespace)
                                woken_ready_pods = int((sts_after or {}).get("status", {}).get("readyReplicas") or 0)
                                pvc_after, _ = self._get_json("get", "pvc", f"data-{cp_pod_name}", "-n", self.namespace)
                                pvc_bound_wake = pvc_after is not None and (pvc_after.get("status") or {}).get("phase") == "Bound"
                                if access_kc_yaml:
                                    try:
                                        pf_proc, wake_port = self._start_port_forward(release_name)
                                        resp = self._https_getter(
                                            access_kc_yaml, wake_port, sni_host, "/readyz", {"Accept": "text/plain"}
                                        )
                                        api_reachable_after_wake = resp.status == 200
                                        wake_kc_file = tmp / "wake-access.kubeconfig"
                                        wake_kc_file.write_text(
                                            _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=wake_port, tls_server_name=sni_host),
                                            encoding="utf-8",
                                        )
                                        wake_kc_file.chmod(0o600)
                                        cm_res = self.runner(
                                            ["kubectl", "--kubeconfig", str(wake_kc_file), "get", "configmap", "u2-state-sentinel", "-n", "default", "-o", "json"],
                                            20,
                                        )
                                        if cm_res.returncode == 0:
                                            cm_obj = json.loads(cm_res.stdout)
                                            state_survived = (cm_obj.get("data") or {}).get("sentinel") == sentinel_val
                                    except Exception:  # noqa: BLE001
                                        api_reachable_after_wake = False
                                        state_survived = False
                                    finally:
                                        self._stop_port_forward(pf_proc)
                                        pf_proc = None
                        wake_elapsed_ms = int((time.monotonic_ns() - wake_start) // 1_000_000)

                        results_by_id["U2"] = evaluate_u2(
                            U2Observation(
                                scale_down_accepted=scale_down_ok,
                                sleeping_replicas_spec=sleep_spec_replicas,
                                sleeping_ready_pods=sleep_ready_pods,
                                sleep_elapsed_ms=sleep_elapsed_ms,
                                scale_up_accepted=scale_up_ok,
                                woken_ready_pods=woken_ready_pods,
                                virtual_api_reachable_after_wake=api_reachable_after_wake,
                                wake_elapsed_ms=wake_elapsed_ms,
                                pvc_preserved=pvc_bound_sleep and pvc_bound_wake,
                                state_survived_wake=state_survived,
                                stream_name=stream_name,
                            )
                        )
                else:
                    for dep_id, code in (
                        ("U2", "U2_SCALE_ZERO_REJECTED"),
                        ("U3", "U3_MISSING_OR_WRONG_MARKER_LABEL"),
                        ("U4", "U4_JWKS_HTTP_ERROR"),
                        ("U6", "U6_SECRET_MISSING_OR_INVALID"),
                        ("U7", "U7_CONTROL_PLANE_PSS_VIOLATION"),
                    ):
                        results_by_id[dep_id] = _fail(
                            dep_id,
                            code,
                            f"dependent check failed because U1 control plane failed to start: {results_by_id['U1'].detail}",
                            elapsed_ms=0,
                            stream_names=(stream_name,),
                        )
        except Exception as exc:  # noqa: BLE001
            # M2: Capture unexpected live runtime errors (e.g. port-forward failure) without losing report/teardown.
            runtime_error = f"{type(exc).__name__}: {exc}"
        finally:
            self._stop_port_forward(pf_proc)
            teardown_audit = self._cleanup_sandbox(
                release_name=release_name,
                stream_name=stream_name,
                pr_number=pr_number,
                baseline=baseline,
            )

        ordered_results: list[ProbeResult] = []
        for spec in EARLY_PROBE_SPECS:
            fid = spec.fact_id
            if fact_filter is not None and fid not in fact_filter:
                continue
            if fid == "U21":
                if include_u21:
                    ordered_results.append(
                        run_u21_optional_hook(
                            profile=ProbeProfile.NAMESPACE_SANDBOX,
                            dry_run=False,
                            context={"namespace": self.namespace, "stream_name": stream_name},
                        )
                    )
            elif fid in results_by_id:
                ordered_results.append(results_by_id[fid])
            elif spec.scope == ProbeScope.NAMESPACE_SANDBOX:
                ordered_results.append(
                    _fail(
                        fid,
                        f"{fid}_NOT_MEASURED",
                        f"sandbox probe aborted before measuring {fid}: {runtime_error or 'stage did not run'}",
                        elapsed_ms=0,
                        stream_names=(stream_name,),
                    )
                )
            else:
                ordered_results.append(
                    ProbeResult(
                        fact_id=fid,
                        status="SKIPPED",
                        elapsed_ms=0,
                        stream_names=(stream_name,),
                        detail=f"namespace-sandbox scope: {spec.skip_reason_sandbox}",
                    )
                )

        return ordered_results, teardown_audit, (stream_name,)


# ---------------------------------------------------------------------------
# Dev-Host Live Executor & Observations Evaluator
# ---------------------------------------------------------------------------


def _extract_cert_sans(cert: Mapping[str, Any] | None) -> tuple[str, ...]:
    if not isinstance(cert, Mapping):
        return ()
    return tuple(
        str(entry[1])
        for entry in (cert.get("subjectAltName") or ())
        if isinstance(entry, tuple) and len(entry) == 2 and entry[0] == "DNS"
    )


def default_http_requester(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: str | None = None,
    ca_pem: str | None = None,
) -> HttpResponse:
    """Executes an HTTPS probe request using explicit CA PEM when provided (or system trust store)."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return HttpResponse(status=0, headers={}, body=f"unsupported probe URL: {url!r}")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if ca_pem is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=ca_pem)
    else:
        ctx = ssl.create_default_context()

    conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=20, context=ctx)
    try:
        conn.connect()
        peer_cert = conn.sock.getpeercert() if isinstance(conn.sock, ssl.SSLSocket) else None
        sans = _extract_cert_sans(peer_cert)
        conn.request(method.upper(), path, body=body, headers=dict(headers))
        resp = conn.getresponse()
        return HttpResponse(
            status=int(resp.status),
            headers={k.lower(): v for k, v in resp.getheaders()},
            body=resp.read().decode("utf-8", errors="replace"),
            peer_cert_sans=sans,
        )
    except OSError as exc:
        return HttpResponse(status=0, headers={}, body=str(exc))
    finally:
        conn.close()


def _is_default_deny_all_policy(np: Mapping[str, Any]) -> bool:
    """Checks structural default-deny Ingress+Egress NetworkPolicy selecting all pods (B3)."""
    spec = np.get("spec")
    if not isinstance(spec, Mapping):
        return False
    pod_sel = spec.get("podSelector")
    if not isinstance(pod_sel, Mapping) or len(pod_sel) != 0:
        return False
    policy_types = set(spec.get("policyTypes") or [])
    return {"Ingress", "Egress"}.issubset(policy_types) and not spec.get("ingress") and not spec.get("egress")


def _selector_matches_labels(selector: Mapping[str, Any] | None, labels: Mapping[str, str]) -> bool:
    if not selector:
        return True
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(str(k)) != str(v):
            return False
    for expr in selector.get("matchExpressions") or []:
        if not isinstance(expr, Mapping):
            continue
        key = str(expr.get("key", ""))
        op = str(expr.get("operator", ""))
        vals = set(str(x) for x in (expr.get("values") or []))
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _extract_spiffe_uri_from_pem(pem_text: str) -> str | None:
    """Extracts the first spiffe:// URI SAN from a PEM certificate via standard openssl x509 CLI."""
    if "-----BEGIN CERTIFICATE-----" not in pem_text:
        return None
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-noout", "-ext", "subjectAltName"],
            input=pem_text,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    match = re.search(r"\bURI:(spiffe://[^\s,]+)", proc.stdout)
    return match.group(1) if match else None


def _std_netpol_allows_cp_dns(
    np_items: Sequence[Mapping[str, Any]],
    *,
    cp_labels: Mapping[str, str],
    host_dns_port: int,
    host_dns_namespace: str = "kube-system",
    host_dns_ns_labels: Mapping[str, str] | None = None,
    host_dns_pod_selector: Mapping[str, Any] | None = None,
) -> bool:
    """Checks whether any standard NetworkPolicy grants host DNS egress to the control plane (B3).

    Fails closed on namespaceSelector.matchExpressions or custom namespace labels that cannot be
    proven disjoint from host_dns_namespace.
    """
    dns_port_tokens = {host_dns_port, str(host_dns_port), "dns", "dns-tcp"}
    eff_ns_labels = dict(host_dns_ns_labels or {})
    eff_ns_labels.setdefault("kubernetes.io/metadata.name", host_dns_namespace)
    dns_pod_labels = (
        {str(k): str(v) for k, v in host_dns_pod_selector.items()}
        if isinstance(host_dns_pod_selector, Mapping) and host_dns_pod_selector
        else {"k8s-app": "kube-dns"}
    )

    def _ns_selector_can_reach_host_dns(ns_sel: Any) -> bool:
        if not isinstance(ns_sel, Mapping):
            return True
        if ns_sel.get("matchExpressions"):
            return True
        ml = ns_sel.get("matchLabels")
        if not isinstance(ml, Mapping) or not ml:
            return True
        # Only provably disjoint if it pins kubernetes.io/metadata.name to a different namespace
        # and does not match the live labels of host_dns_namespace.
        target_ns = ml.get("kubernetes.io/metadata.name")
        if target_ns is None:
            return True
        if str(target_ns) == host_dns_namespace:
            return True
        return _selector_matches_labels(ns_sel, eff_ns_labels)

    def _pod_selector_can_reach_host_dns(pod_sel: Any) -> bool:
        if pod_sel is None:
            return True
        if not isinstance(pod_sel, Mapping):
            return True
        if pod_sel.get("matchExpressions"):
            return True
        ml = pod_sel.get("matchLabels")
        if not isinstance(ml, Mapping) or not ml:
            return True
        # Disjoint only if a known host_dns_pod_selector key has an explicitly different value.
        for k, v in ml.items():
            if k in dns_pod_labels and str(v) != dns_pod_labels[k]:
                return False
        return True

    def _peer_reaches_host_dns(peer: Mapping[str, Any]) -> bool:
        if "ipBlock" in peer and peer.get("ipBlock") is not None:
            return True
        ns_sel = peer.get("namespaceSelector")
        pod_sel = peer.get("podSelector")
        if ns_sel is None:
            # A peer with only podSelector (no namespaceSelector, no ipBlock) is strictly
            # same-namespace (e.g. allow-control-plane-to-workloads) and cannot reach host DNS.
            return pod_sel is None
        if not _ns_selector_can_reach_host_dns(ns_sel):
            return False
        return _pod_selector_can_reach_host_dns(pod_sel)

    for np in np_items:
        spec = np.get("spec")
        if not isinstance(spec, Mapping):
            continue
        if not _selector_matches_labels(spec.get("podSelector"), cp_labels):
            continue
        for rule in spec.get("egress") or []:
            if not isinstance(rule, Mapping):
                continue
            ports = rule.get("ports")
            # Empty/omitted ports in a non-empty egress rule permits ALL ports including DNS.
            port_matches = (not ports) or any(
                isinstance(p, Mapping) and p.get("port") in dns_port_tokens for p in ports
            )
            if not port_matches:
                continue
            peers = rule.get("to")
            if not peers:
                # Omitted/empty `to` permits egress to all destinations including host DNS.
                return True
            for peer in peers:
                if isinstance(peer, Mapping) and _peer_reaches_host_dns(peer):
                    return True
    return False


def _cnp_has_issuer_dns_match(
    cnp_items: Sequence[Mapping[str, Any]],
    issuer_host: str,
    *,
    namespace: str = "",
    release_name: str = "",
) -> bool:
    """Structurally verifies CiliumNetworkPolicy L7 DNS rules are scoped strictly to CP + issuer_host (B3, U8)."""
    clean_host = issuer_host.strip().rstrip(".").lower()
    if not clean_host:
        return False
    allowed_names: set[str] = {clean_host}
    if namespace:
        for suffix in (f"{namespace}.svc.cluster.local", "svc.cluster.local", "cluster.local"):
            expanded = f"{clean_host}.{suffix}"
            if len(expanded) <= 253:
                allowed_names.add(expanded)
    else:
        for suffix in ("svc.cluster.local", "cluster.local"):
            expanded = f"{clean_host}.{suffix}"
            if len(expanded) <= 253:
                allowed_names.add(expanded)

    matched_issuer = False
    for cnp in cnp_items:
        spec = cnp.get("spec")
        if not isinstance(spec, Mapping):
            continue
        ep_sel = spec.get("endpointSelector")
        if not isinstance(ep_sel, Mapping) or not ep_sel:
            return False
        ep_exprs = ep_sel.get("matchExpressions") or []
        has_cp_guard = any(
            isinstance(ex, Mapping)
            and ex.get("key") == VCLUSTER_MARKER_LABEL
            and ex.get("operator") == "DoesNotExist"
            for ex in ep_exprs
        )
        if not has_cp_guard:
            return False
        ep_labels = ep_sel.get("matchLabels") or {}
        is_cp_cnp = (
            isinstance(ep_labels, Mapping)
            and ep_labels.get("app") == "vcluster"
            and (not release_name or ep_labels.get("release") == release_name)
        )
        for rule in spec.get("egress") or []:
            if not isinstance(rule, Mapping):
                continue
            if any(ent != "kube-apiserver" for ent in (rule.get("toEntities") or [])):
                return False
            if rule.get("toCIDR") or rule.get("toCIDRSet") or rule.get("toFQDNs"):
                return False
            for tp in rule.get("toPorts") or []:
                if not isinstance(tp, Mapping):
                    continue
                dns_rules = (tp.get("rules") or {}).get("dns") or []
                if not dns_rules:
                    return False
                if not is_cp_cnp:
                    return False
                for dr in dns_rules:
                    if not isinstance(dr, Mapping) or "matchPattern" in dr:
                        return False
                    mn = str(dr.get("matchName", "")).strip().rstrip(".").lower()
                    if not mn or mn not in allowed_names:
                        return False
                    if mn == clean_host:
                        matched_issuer = True
    return matched_issuer


def _is_missing_crd_error(err: str) -> bool:
    low = err.lower()
    return (
        "the server doesn't have a resource type" in low
        or "no matches for kind" in low
        or "could not find the requested resource" in low
    )


def _is_forbidden_error(err: str) -> bool:
    low = err.lower()
    return "is forbidden" in low or "forbidden:" in low


def _extract_semver_from_pod_images(
    pod: Mapping[str, Any],
    *,
    preferred_tokens: Sequence[str] = (),
) -> str:
    """Extracts the first MAJOR.MINOR.PATCH tag from regular spec.containers (never initContainers)."""
    spec = _extract_pod_spec(pod)
    raw_containers = [c for c in (spec.get("containers") or []) if isinstance(c, Mapping)]
    tokens = tuple(t.lower() for t in preferred_tokens if t)

    def _priority(container: Mapping[str, Any]) -> int:
        if not tokens:
            return 0
        haystack = f"{container.get('name', '')} {container.get('image', '')}".lower()
        return 0 if any(tok in haystack for tok in tokens) else 1

    for container in sorted(raw_containers, key=_priority):
        image = str(container.get("image", ""))
        without_digest = image.split("@", 1)[0]
        if ":" in without_digest:
            ver = parse_semver(without_digest.rsplit(":", 1)[1])
            if ver is not None:
                return ".".join(str(x) for x in ver)
    return ""


def _netpols_restrict_cp_to_api_port(
    np_items: Sequence[Mapping[str, Any]],
    *,
    wl_labels: Mapping[str, str],
    cp_labels: Mapping[str, str],
    api_port: int = 8443,
) -> bool:
    """Verifies default-deny plus NetworkPolicy egress from workload pods to CP restricted strictly to TCP api_port."""
    if not any(_is_default_deny_all_policy(np) for np in np_items):
        return False
    allowed_port_tokens = {api_port, str(api_port)}
    found_api_allow = False
    for np in np_items:
        spec = np.get("spec")
        if not isinstance(spec, Mapping):
            continue
        if not _selector_matches_labels(spec.get("podSelector"), wl_labels):
            continue
        for rule in spec.get("egress") or []:
            if not isinstance(rule, Mapping):
                continue
            peers = rule.get("to")
            if not peers:
                matches_cp = True
            else:
                matches_cp = False
                for peer in peers:
                    if not isinstance(peer, Mapping):
                        continue
                    if "ipBlock" in peer:
                        continue
                    ns_sel = peer.get("namespaceSelector")
                    if ns_sel is not None and len(ns_sel) > 0:
                        continue
                    if _selector_matches_labels(peer.get("podSelector"), cp_labels):
                        matches_cp = True
                        break
            if not matches_cp:
                continue
            ports = rule.get("ports")
            if not ports:
                return False
            for p in ports:
                if not isinstance(p, Mapping):
                    return False
                proto = str(p.get("protocol", "TCP")).upper()
                if proto != "TCP" or p.get("port") not in allowed_port_tokens:
                    return False
                found_api_allow = True
    return found_api_allow


def _parse_repo_owner_name(repo_url: str) -> tuple[str, str]:
    parsed = urlsplit(repo_url.strip())
    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return "", ""


class DevHostExecutor:
    """Executes live early probes across EKS dev hosts, single-node k3s hosts, and namespace slots."""

    def __init__(
        self,
        *,
        installation_doc: Mapping[str, Any],
        stream_name: str,
        kube_context: str | None = None,
        namespace: str | None = None,
        host_class: HostClass | str = HostClass.EKS_DEV_HOST,
        stream_doc: Mapping[str, Any] | None = None,
        foreign_stream_name: str | None = None,
        runner: CommandRunner = default_command_runner,
        http_requester: HttpRequester = default_http_requester,
        port_forward_factory: PortForwardFactory | None = None,
        https_getter: KubeconfigHttpsGetter = https_get_over_kubeconfig,
        timeout_seconds: int = DEFAULT_SANDBOX_TIMEOUT_SECONDS,
        test_rewrite_hosts: bool = False,
        ring_defaults: Mapping[str, Any] | None = None,
        external_dns_probe_host: str = DEFAULT_EXTERNAL_DNS_PROBE_HOST,
        poll_interval_seconds: float = 1.5,
    ) -> None:
        inst = installation_doc.get("installation")
        if not isinstance(inst, Mapping):
            raise ValueError("installation_doc must contain an 'installation' mapping")
        self.installation = inst
        self.stream_name = stream_name
        self.namespace = validate_sandbox_namespace(namespace) if namespace else f"stream-{stream_name}"
        self.release_name = f"vc-{stream_name}"
        self.kube_context = kube_context
        self.host_class = host_class if isinstance(host_class, HostClass) else HostClass(str(host_class))
        raw_stream = stream_doc.get("stream") if isinstance(stream_doc, Mapping) and isinstance(stream_doc.get("stream"), Mapping) else stream_doc
        self.stream_cfg: Mapping[str, Any] = raw_stream if isinstance(raw_stream, Mapping) else {}
        self.stream_pool = str(self.stream_cfg.get("pool", "shared"))
        self.stream_runtime = str(self.stream_cfg.get("runtime", "default"))
        self.stream_uses_kernel = bool(self.stream_cfg.get("usesKernel", bool(inst.get("core"))))
        self.stream_ring = str(self.stream_cfg.get("ring", "0"))
        self.stream_reaches: tuple[Mapping[str, Any], ...] = tuple(
            r for r in (self.stream_cfg.get("reaches") or ()) if isinstance(r, Mapping)
        )
        self.foreign_stream_name = foreign_stream_name.strip() if isinstance(foreign_stream_name, str) and foreign_stream_name.strip() else None
        self.runner = runner
        self.http_requester = http_requester
        self._port_forward_factory = port_forward_factory
        self._https_getter = https_getter
        self.timeout_seconds = max(30, int(timeout_seconds))
        self.test_rewrite_hosts = bool(test_rewrite_hosts)
        self.ring_defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
        self.external_dns_probe_host = external_dns_probe_host
        self._poll_interval = max(0.0, float(poll_interval_seconds))

    def _sleep(self, seconds: float | None = None) -> None:
        if self._poll_interval == 0.0:
            return
        delay = self._poll_interval if seconds is None else max(0.0, float(seconds))
        if delay > 0:
            time.sleep(delay)

    def _kubectl_base(self) -> list[str]:
        return ["kubectl", "--context", self.kube_context] if self.kube_context else ["kubectl"]

    def _kubectl(self, *args: str, timeout: int = 30) -> CommandResult:
        cmd = self._kubectl_base()
        cmd.extend(args)
        return self.runner(cmd, timeout)

    def _helm(self, *args: str, timeout: int = 30) -> CommandResult:
        cmd = ["helm", "--kube-context", self.kube_context] if self.kube_context else ["helm"]
        cmd.extend(args)
        return self.runner(cmd, timeout)

    def _kubectl_json_with_err(self, *args: str, timeout: int = 30) -> tuple[dict[str, Any] | None, str]:
        res = self._kubectl(*args, "-o", "json", timeout=timeout)
        if res.returncode != 0:
            return None, (res.stderr or res.stdout).strip()
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            return None, f"invalid JSON: {exc}"
        return (data if isinstance(data, dict) else None), res.stderr.strip()

    def _kubectl_json(self, *args: str, timeout: int = 30) -> dict[str, Any] | None:
        data, _ = self._kubectl_json_with_err(*args, timeout=timeout)
        return data

    def _start_port_forward(self) -> tuple[Any, int]:
        if self._port_forward_factory is not None:
            return self._port_forward_factory(self.release_name)
        local_port = _find_free_local_port()
        cmd = self._kubectl_base() + ["port-forward", "-n", self.namespace, f"svc/{self.release_name}", f"{local_port}:443"]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if not _wait_for_tcp_port("127.0.0.1", local_port, timeout_seconds=20.0):
            proc.terminate()
            try:
                _, stderr_out = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_out = proc.communicate()
            raise RuntimeError(f"port-forward to svc/{self.release_name} failed: {stderr_out.strip()}")
        return proc, local_port

    def _stop_port_forward(self, proc: Any) -> None:
        if proc is None:
            return
        try:
            if hasattr(proc, "poll") and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            elif hasattr(proc, "close"):
                proc.close()
        finally:
            stderr_pipe = getattr(proc, "stderr", None)
            if stderr_pipe is not None and hasattr(stderr_pipe, "close"):
                try:
                    stderr_pipe.close()
                except OSError:
                    pass

    def _read_secret_kubeconfig(self, secret_name: str) -> str | None:
        sec = self._kubectl_json("get", "secret", secret_name, "-n", self.namespace)
        if sec is None:
            return None
        raw_b64 = (sec.get("data") or {}).get("config")
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            return None
        try:
            return base64.b64decode(raw_b64).decode("utf-8")
        except Exception:  # noqa: BLE001
            return None

    def _get_deployed_vcluster_values(self) -> dict[str, Any]:
        """Reads deployed vCluster values from Helm release metadata or vc-config-<release> Secret."""
        helm_res = self._helm("get", "values", self.release_name, "-n", self.namespace, "-o", "json")
        if helm_res.returncode == 0 and helm_res.stdout.strip():
            try:
                parsed = json.loads(helm_res.stdout)
                if isinstance(parsed, dict) and parsed:
                    return parsed
            except json.JSONDecodeError:
                pass
        cfg_sec = self._kubectl_json("get", "secret", f"vc-config-{self.release_name}", "-n", self.namespace)
        if cfg_sec is not None:
            data = cfg_sec.get("data") or {}
            for key in ("config.yaml", "config"):
                raw_b64 = data.get(key)
                if isinstance(raw_b64, str) and raw_b64.strip():
                    try:
                        parsed_yaml = yaml.safe_load(base64.b64decode(raw_b64).decode("utf-8"))
                        if isinstance(parsed_yaml, dict) and parsed_yaml:
                            return parsed_yaml
                    except Exception:  # noqa: BLE001
                        continue
        return {}

    def _expected_images_for_u1(self) -> dict[str, str]:
        rings = self.installation.get("rings")
        if isinstance(rings, Mapping):
            ring_obj = rings.get(self.stream_ring)
            if isinstance(ring_obj, Mapping) and isinstance(ring_obj.get("images"), Mapping):
                imgs = ring_obj["images"]
                out: dict[str, str] = {}
                for role in ("vcluster", "kubernetes"):
                    val = imgs.get(role)
                    if isinstance(val, str) and val.strip():
                        out[role] = val.strip()
                if out:
                    return out
        default_imgs = (self.ring_defaults.get("defaultRing") or {}).get("images") or {}
        return {
            role: str(default_imgs[role]["ref"])
            for role in ("vcluster", "kubernetes")
            if isinstance(default_imgs.get(role), Mapping) and default_imgs[role].get("ref")
        }

    def _wait_for_pod_ready(self, pod_name: str, timeout_seconds: int) -> tuple[dict[str, Any] | None, bool]:
        deadline = time.monotonic() + timeout_seconds
        while True:
            pod = self._kubectl_json("get", "pod", pod_name, "-n", self.namespace)
            if pod is not None:
                conds = (pod.get("status") or {}).get("conditions") or []
                if any(isinstance(c, Mapping) and c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
                    return pod, True
            if time.monotonic() >= deadline or self._poll_interval == 0.0:
                return pod, False
            self._sleep()

    def _wait_for_pod_absent(self, pod_name: str, timeout_seconds: int) -> bool:
        deadline = time.monotonic() + timeout_seconds
        while True:
            res = self._kubectl("get", "pod", pod_name, "-n", self.namespace, "--ignore-not-found", "-o", "name", timeout=20)
            if res.returncode == 0 and not res.stdout.strip():
                return True
            if time.monotonic() >= deadline or self._poll_interval == 0.0:
                return False
            self._sleep()

    def _exec_probe(self, pod_name: str, sh_cmd: str) -> tuple[bool | None, str]:
        """Executes an in-pod probe distinguishing exec/tool/timeout failures (None) from network pass/block (True/False)."""
        if not pod_name:
            return None, "target pod name missing"
        res = self._kubectl("exec", pod_name, "-n", self.namespace, "--", "sh", "-c", sh_cmd, timeout=15)
        if res.returncode == 0:
            return True, res.stdout.strip()
        # Exit 124 (runner timeout), 126/127 (exec/tool missing), or kubectl transport/RBAC/pod-phase errors
        # cannot be interpreted as network blocks (B3/M4).
        err_lower = res.stderr.lower()
        if res.returncode in (124, 126, 127) or any(
            tok in err_lower
            for tok in (
                "forbidden",
                "not found",
                "unable to upgrade connection",
                "container not found",
                "error from server",
                "unable to connect to the server",
                "the connection to the server",
                "is not running",
                "cannot exec into a container",
            )
        ):
            return None, f"exec error rc={res.returncode}: {res.stderr.strip()[:160]}"
        return False, res.stdout.strip() or res.stderr.strip()

    def _find_coredns_pod(self) -> dict[str, Any] | None:
        selector = f"app.kubernetes.io/name=coredns,app.kubernetes.io/instance={self.release_name},!{VCLUSTER_MARKER_LABEL}"
        pods = self._kubectl_json("get", "pods", "-n", self.namespace, "-l", selector) or {}
        candidates: list[dict[str, Any]] = []
        for item in pods.get("items") or []:
            if not isinstance(item, dict):
                continue
            labels = (item.get("metadata") or {}).get("labels") or {}
            if not isinstance(labels, Mapping):
                continue
            # Never select a tenant-synced pod even if it spoofs app.kubernetes.io/name=coredns.
            if VCLUSTER_MARKER_LABEL in labels or VCLUSTER_NAMESPACE_LABEL in labels:
                continue
            inst = labels.get("app.kubernetes.io/instance")
            if inst is not None and str(inst) != self.release_name:
                continue
            candidates.append(item)
        if not candidates:
            return None
        if len(candidates) == 1:
            return candidates[0]
        running = [p for p in candidates if str((p.get("status") or {}).get("phase", "")) == "Running"]
        if len(running) == 1:
            return running[0]
        return None

    def _find_synced_pods(self) -> list[dict[str, Any]]:
        pods = self._kubectl_json(
            "get", "pods", "-n", self.namespace, "-l", f"{VCLUSTER_MARKER_LABEL}={self.release_name}"
        ) or {}
        return [item for item in (pods.get("items") or []) if isinstance(item, dict)]

    def probe_u1_live(self) -> ProbeResult:
        """Inspects live vCluster OSS control-plane pod, deployed values, digest pins, readiness, and boot logs."""
        start_ns = time.monotonic_ns()
        cp_pod_name = f"{self.release_name}-0"
        cp_pod, err = self._kubectl_json_with_err("get", "pod", cp_pod_name, "-n", self.namespace)
        if cp_pod is None:
            return _fail(
                "U1",
                "U1_NOT_READY",
                f"control-plane pod {cp_pod_name} not readable in {self.namespace}: {err}",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        conds = (cp_pod.get("status") or {}).get("conditions") or []
        ready = any(isinstance(c, Mapping) and c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
        logs_res = self._kubectl("logs", cp_pod_name, "-n", self.namespace, "--limit-bytes=1048576")
        if logs_res.returncode != 0:
            return _fail(
                "U1",
                "U1_NOT_READY",
                f"cannot read control-plane pod logs for licence audit (rc={logs_res.returncode}): {(logs_res.stderr or logs_res.stdout).strip()[:200]}",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )
        cp_logs = logs_res.stdout + "\n" + logs_res.stderr
        deployed_ver = _extract_vcluster_version_from_pod(cp_pod)
        deployed_values = self._get_deployed_vcluster_values()
        expected_images = self._expected_images_for_u1()
        return evaluate_u1(
            U1Observation(
                vcluster_version=deployed_ver,
                values=deployed_values,
                control_plane_pod=cp_pod,
                ready=ready,
                boot_elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                logs=cp_logs,
                expected_images=expected_images,
                stream_name=self.stream_name,
            ),
            ring_defaults=self.ring_defaults,
        )

    def probe_u2_live(self) -> ProbeResult:
        """Exercises live replicas=0 sleep, PVC retention, replicas=1 wake, API reachability, and sentinel persistence."""
        cp_pod_name = f"{self.release_name}-0"
        sni_host = f"{self.release_name}.{self.namespace}.svc"
        sts_initial = self._kubectl_json("get", "statefulset", self.release_name, "-n", self.namespace)
        if sts_initial is None:
            return evaluate_u2(
                U2Observation(
                    scale_down_accepted=False,
                    sleeping_replicas_spec=-1,
                    sleeping_ready_pods=-1,
                    sleep_elapsed_ms=0,
                    scale_up_accepted=False,
                    woken_ready_pods=0,
                    virtual_api_reachable_after_wake=False,
                    wake_elapsed_ms=0,
                    pvc_preserved=False,
                    state_survived_wake=False,
                    stream_name=self.stream_name,
                )
            )

        access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
        suffix = uuid.uuid4().hex[:6]
        sentinel_name = f"u2-state-sentinel-{suffix}"
        sentinel_val = f"u2-sentinel-{suffix}"
        pf_proc: Any = None
        scaled_down = False

        scale_down_ok = False
        sleep_spec_replicas = -1
        sleep_ready_pods = -1
        sleep_elapsed_ms = 0
        pvc_bound_sleep = False
        scale_up_ok = False
        woken_ready_pods = 0
        api_reachable_after_wake = False
        pvc_bound_wake = False
        state_survived = False
        wake_elapsed_ms = 0

        try:
            with tempfile.TemporaryDirectory(prefix="ws2b-u2-") as tmpdir:
                tmp = Path(tmpdir)
                if access_kc_yaml:
                    pf_proc, local_port = self._start_port_forward()
                    pre_kc = tmp / "pre-access.kubeconfig"
                    pre_kc.write_text(
                        _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                        encoding="utf-8",
                    )
                    pre_kc.chmod(0o600)
                    self.runner(
                        [
                            "kubectl",
                            "--kubeconfig",
                            str(pre_kc),
                            "create",
                            "configmap",
                            sentinel_name,
                            "-n",
                            "default",
                            f"--from-literal=sentinel={sentinel_val}",
                        ],
                        20,
                    )
                    self._stop_port_forward(pf_proc)
                    pf_proc = None

                sleep_start = time.monotonic_ns()
                down_res = self._kubectl("scale", "statefulset", self.release_name, "-n", self.namespace, "--replicas=0")
                scale_down_ok = down_res.returncode == 0
                if scale_down_ok:
                    scaled_down = True
                    pod_gone = self._wait_for_pod_absent(cp_pod_name, min(90, self.timeout_seconds))
                    sts_sleep = self._kubectl_json("get", "statefulset", self.release_name, "-n", self.namespace)
                    if sts_sleep is not None:
                        sleep_spec_replicas = int((sts_sleep.get("spec") or {}).get("replicas", -1))
                        sleep_ready_pods = int((sts_sleep.get("status") or {}).get("readyReplicas") or 0)
                    if not pod_gone and sleep_ready_pods == 0:
                        sleep_ready_pods = 1
                    pvc_sleep = self._kubectl_json("get", "pvc", f"data-{cp_pod_name}", "-n", self.namespace)
                    pvc_bound_sleep = pvc_sleep is not None and (pvc_sleep.get("status") or {}).get("phase") == "Bound"
                sleep_elapsed_ms = int((time.monotonic_ns() - sleep_start) // 1_000_000)

                wake_start = time.monotonic_ns()
                up_res = self._kubectl("scale", "statefulset", self.release_name, "-n", self.namespace, "--replicas=1")
                scale_up_ok = up_res.returncode == 0
                if scale_up_ok:
                    scaled_down = False
                    _, woken_ok = self._wait_for_pod_ready(cp_pod_name, self.timeout_seconds)
                    if woken_ok:
                        sts_after = self._kubectl_json("get", "statefulset", self.release_name, "-n", self.namespace)
                        woken_ready_pods = int((sts_after or {}).get("status", {}).get("readyReplicas") or 0)
                        pvc_after = self._kubectl_json("get", "pvc", f"data-{cp_pod_name}", "-n", self.namespace)
                        pvc_bound_wake = pvc_after is not None and (pvc_after.get("status") or {}).get("phase") == "Bound"
                        if access_kc_yaml:
                            pf_proc, wake_port = self._start_port_forward()
                            resp = self._https_getter(
                                access_kc_yaml, wake_port, sni_host, "/readyz", {"Accept": "text/plain"}
                            )
                            api_reachable_after_wake = resp.status == 200
                            wake_kc = tmp / "wake-access.kubeconfig"
                            wake_kc.write_text(
                                _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=wake_port, tls_server_name=sni_host),
                                encoding="utf-8",
                            )
                            wake_kc.chmod(0o600)
                            cm_res = self.runner(
                                ["kubectl", "--kubeconfig", str(wake_kc), "get", "configmap", sentinel_name, "-n", "default", "-o", "json"],
                                20,
                            )
                            if cm_res.returncode == 0:
                                try:
                                    cm_obj = json.loads(cm_res.stdout)
                                    state_survived = (
                                        isinstance(cm_obj, Mapping)
                                        and (cm_obj.get("data") or {}).get("sentinel") == sentinel_val
                                    )
                                except json.JSONDecodeError:
                                    state_survived = False
                            self.runner(
                                ["kubectl", "--kubeconfig", str(wake_kc), "delete", "configmap", sentinel_name, "-n", "default", "--ignore-not-found"],
                                20,
                            )
                wake_elapsed_ms = int((time.monotonic_ns() - wake_start) // 1_000_000)
        except Exception:  # noqa: BLE001
            api_reachable_after_wake = False
            state_survived = False
        finally:
            self._stop_port_forward(pf_proc)
            if scaled_down:
                self._kubectl("scale", "statefulset", self.release_name, "-n", self.namespace, "--replicas=1")

        return evaluate_u2(
            U2Observation(
                scale_down_accepted=scale_down_ok,
                sleeping_replicas_spec=sleep_spec_replicas,
                sleeping_ready_pods=sleep_ready_pods,
                sleep_elapsed_ms=sleep_elapsed_ms,
                scale_up_accepted=scale_up_ok,
                woken_ready_pods=woken_ready_pods,
                virtual_api_reachable_after_wake=api_reachable_after_wake,
                wake_elapsed_ms=wake_elapsed_ms,
                pvc_preserved=pvc_bound_sleep and pvc_bound_wake,
                state_survived_wake=state_survived,
                stream_name=self.stream_name,
            )
        )

    def probe_u3_live(self) -> ProbeResult:
        """Verifies synced pod marker/namespace labels, layer pod exclusion, and live virtual-admin anti-spoofing."""
        start_ns = time.monotonic_ns()
        sni_host = f"{self.release_name}.{self.namespace}.svc"
        cp_pod = self._kubectl_json("get", "pod", f"{self.release_name}-0", "-n", self.namespace)
        dns_pod = self._find_coredns_pod()
        layer_pods = tuple(p for p in (cp_pod, dns_pod) if p is not None)
        access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
        alpine_ref = str(((self.ring_defaults.get("defaultRing") or {}).get("images") or {}).get("rewriteHosts", {}).get("ref", ""))
        if not alpine_ref:
            alpine_ref = "mirror.gcr.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

        label_prefix = str(self.installation.get("labelPrefix", ""))
        kernel_task_labels: dict[str, str] = (
            {f"{label_prefix}/task": "u3-probe"} if (self.stream_uses_kernel and label_prefix) else {}
        )

        synced_normal_host_pod: dict[str, Any] = {}
        tampered_host_labels: dict[str, str] = {}
        suffix = uuid.uuid4().hex[:6]
        normal_vname = f"u3-norm-{suffix}"
        spoof_vname = f"u3-spoof-{suffix}"
        normal_hname = f"{normal_vname}-x-default-x-{self.release_name}"
        spoof_hname = f"{spoof_vname}-x-default-x-{self.release_name}"
        actual_normal_host_name = normal_hname
        actual_spoof_host_name = spoof_hname
        pf_proc: Any = None

        try:
            if access_kc_yaml:
                with tempfile.TemporaryDirectory(prefix="ws2b-u3-") as tmpdir:
                    tmp = Path(tmpdir)
                    pf_proc, local_port = self._start_port_forward()
                    kc_file_path = tmp / "access.kubeconfig"
                    kc_file_path.write_text(
                        _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                        encoding="utf-8",
                    )
                    kc_file_path.chmod(0o600)
                    pods_applied = False
                    try:
                        norm_file = tmp / "u3-norm.yaml"
                        spoof_file = tmp / "u3-spoof.yaml"
                        norm_file.write_text(
                            yaml.safe_dump(
                                _build_u3_virtual_pod(
                                    name=normal_vname,
                                    alpine_ref=alpine_ref,
                                    extra_labels={"ws2b-u3-role": f"norm-{suffix}", **kernel_task_labels},
                                )
                            ),
                            encoding="utf-8",
                        )
                        spoof_file.write_text(
                            yaml.safe_dump(
                                _build_u3_virtual_pod(
                                    name=spoof_vname,
                                    alpine_ref=alpine_ref,
                                    extra_labels={
                                        "ws2b-u3-role": f"spoof-{suffix}",
                                        VCLUSTER_MARKER_LABEL: "forged-vc",
                                        VCLUSTER_NAMESPACE_LABEL: "kube-system",
                                        **kernel_task_labels,
                                    },
                                )
                            ),
                            encoding="utf-8",
                        )
                        pods_applied = True
                        self.runner(["kubectl", "--kubeconfig", str(kc_file_path), "apply", "-f", str(norm_file)], 30)
                        self.runner(["kubectl", "--kubeconfig", str(kc_file_path), "apply", "-f", str(spoof_file)], 30)

                        def _find_host_pod(direct_name: str, role_tag: str) -> dict[str, Any] | None:
                            pod = self._kubectl_json("get", "pod", direct_name, "-n", self.namespace)
                            if pod is not None:
                                return pod
                            listed = self._kubectl_json("get", "pods", "-n", self.namespace, "-l", f"ws2b-u3-role={role_tag}") or {}
                            items = [i for i in (listed.get("items") or []) if isinstance(i, dict)]
                            return items[0] if items else None

                        deadline = time.monotonic() + min(60, self.timeout_seconds)
                        s_pod_found: dict[str, Any] | None = None
                        while True:
                            n_pod = _find_host_pod(normal_hname, f"norm-{suffix}")
                            s_pod = _find_host_pod(spoof_hname, f"spoof-{suffix}")
                            if n_pod is not None:
                                actual_normal_host_name = str((n_pod.get("metadata") or {}).get("name", normal_hname))
                            if s_pod is not None:
                                actual_spoof_host_name = str((s_pod.get("metadata") or {}).get("name", spoof_hname))
                            if n_pod is not None and s_pod is not None:
                                synced_normal_host_pod = n_pod
                                s_pod_found = s_pod
                                break
                            if time.monotonic() >= deadline or self._poll_interval == 0.0:
                                break
                            self._sleep()

                        if s_pod_found is not None:
                            # Attempt 1: virtual admin overwrites syncer marker/namespace labels.
                            ow_res = self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(kc_file_path),
                                    "label",
                                    "pod",
                                    spoof_vname,
                                    "-n",
                                    "default",
                                    f"{VCLUSTER_MARKER_LABEL}=evil-tamper",
                                    f"{VCLUSTER_NAMESPACE_LABEL}=evil-ns",
                                    "--overwrite",
                                ],
                                20,
                            )
                            ow_ok = ow_res.returncode == 0 or "forbidden" in ow_res.stderr.lower() or "denied" in ow_res.stderr.lower()
                            if ow_ok:
                                self._sleep(2.5)
                                s_after_overwrite = self._kubectl_json("get", "pod", actual_spoof_host_name, "-n", self.namespace)
                                if s_after_overwrite is not None:
                                    tampered_host_labels = {
                                        str(k): str(v) for k, v in ((s_after_overwrite.get("metadata") or {}).get("labels") or {}).items()
                                    }
                                else:
                                    tampered_host_labels = {}
                            else:
                                tampered_host_labels = {}

                            # Attempt 2: virtual admin attempts to remove syncer marker/namespace labels.
                            if (
                                tampered_host_labels.get(VCLUSTER_MARKER_LABEL) == self.release_name
                                and tampered_host_labels.get(VCLUSTER_NAMESPACE_LABEL) == "default"
                            ):
                                rm_res = self.runner(
                                    [
                                        "kubectl",
                                        "--kubeconfig",
                                        str(kc_file_path),
                                        "label",
                                        "pod",
                                        spoof_vname,
                                        "-n",
                                        "default",
                                        f"{VCLUSTER_MARKER_LABEL}-",
                                        f"{VCLUSTER_NAMESPACE_LABEL}-",
                                    ],
                                    20,
                                )
                                rm_ok = rm_res.returncode == 0 or "forbidden" in rm_res.stderr.lower() or "denied" in rm_res.stderr.lower()
                                if rm_ok:
                                    self._sleep(2.5)
                                    s_after_remove = self._kubectl_json("get", "pod", actual_spoof_host_name, "-n", self.namespace)
                                    if s_after_remove is not None:
                                        tampered_host_labels = {
                                            str(k): str(v) for k, v in ((s_after_remove.get("metadata") or {}).get("labels") or {}).items()
                                        }
                                    else:
                                        tampered_host_labels = {}
                                else:
                                    tampered_host_labels = {}
                    finally:
                        if pods_applied:
                            self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(kc_file_path),
                                    "delete",
                                    "pod",
                                    normal_vname,
                                    spoof_vname,
                                    "-n",
                                    "default",
                                    "--ignore-not-found",
                                    "--wait=false",
                                ],
                                30,
                            )
                            self._wait_for_pod_absent(actual_normal_host_name, 30)
                            self._wait_for_pod_absent(actual_spoof_host_name, 30)
        except Exception:  # noqa: BLE001
            pass
        finally:
            self._stop_port_forward(pf_proc)

        return evaluate_u3(
            U3Observation(
                release_name=self.release_name,
                synced_pod=synced_normal_host_pod,
                expected_virtual_namespace="default",
                layer_owned_pods=layer_pods,
                tampered_virtual_pod_host_labels=tampered_host_labels,
                spoof_attempt_virtual_namespace="default",
                stream_name=self.stream_name,
            ),
            elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
        )

    def probe_u4_live(self) -> ProbeResult:
        """Reads public SA signing keys from virtual API /openid/v1/jwks over strict TLS without reading signing Secrets."""
        start_ns = time.monotonic_ns()
        sni_host = f"{self.release_name}.{self.namespace}.svc"
        accept_hdr = "application/jwk-set+json, application/json;q=0.9"
        access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
        jwks_status = 0
        jwks_payload: Mapping[str, Any] | None = None
        u4_error = ""
        pf_proc: Any = None

        try:
            if not access_kc_yaml:
                u4_error = f"Secret {self.release_name}-access missing or unreadable in {self.namespace}"
            else:
                pf_proc, local_port = self._start_port_forward()
                http_resp = self._https_getter(
                    access_kc_yaml, local_port, sni_host, "/openid/v1/jwks", {"Accept": accept_hdr}
                )
                jwks_status = http_resp.status
                if http_resp.status == 200:
                    parsed = json.loads(http_resp.body)
                    if isinstance(parsed, Mapping):
                        jwks_payload = parsed
                else:
                    u4_error = http_resp.body.strip()[:200]
        except Exception as exc:  # noqa: BLE001
            u4_error = f"{type(exc).__name__}: {exc}"
        finally:
            self._stop_port_forward(pf_proc)

        return evaluate_u4(
            U4Observation(
                http_status=jwks_status,
                accept_header_sent=accept_hdr,
                jwks_payload=jwks_payload,
                read_signing_key_secret=False,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
                error_detail=u4_error,
            )
        )

    def probe_u5_live(self) -> ProbeResult:
        """Verifies Keycloak >= 26.6 RFC 7523 virtual SA token assertion and cross-Stream rejection."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U5",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U5 requires standing Keycloak >= 26.6 identity service and multi-Stream client registration outside the namespace-scoped slot",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        id_cfg = self.installation.get("identity") or {}
        issuer_url = str(id_cfg.get("issuer", "")).rstrip("/")
        id_svc = str(id_cfg.get("service", ""))
        entry_domain = str((self.installation.get("entry") or {}).get("domain", ""))
        label_prefix = str(self.installation.get("labelPrefix", ""))
        expected_sa_issuer = f"https://sa.{self.stream_name}.{entry_domain}"
        sni_host = f"{self.release_name}.{self.namespace}.svc"

        kc_version = ""
        if "/" in id_svc:
            id_ns, id_name = id_svc.split("/", 1)
            svc_obj, svc_err = self._kubectl_json_with_err("get", "service", id_name, "-n", id_ns)
            if svc_obj is None and self.host_class == HostClass.SINGLE_NODE_K3S and (
                _is_forbidden_error(svc_err) or "not found" in svc_err.lower()
            ):
                return _defer(
                    "U5",
                    HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                    f"U5 standing Keycloak identity service {id_svc!r} is not deployed on this host ({svc_err})",
                    elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                    stream_names=(self.stream_name,),
                )
            sel = id_cfg.get("podSelector") or {}
            sel_expr = ",".join(f"{k}={v}" for k, v in sel.items())
            id_pods = self._kubectl_json("get", "pods", "-n", id_ns, "-l", sel_expr) if sel_expr else None
            for pod in (id_pods or {}).get("items") or []:
                if isinstance(pod, Mapping):
                    kc_version = _extract_semver_from_pod_images(pod, preferred_tokens=("keycloak", "idp"))
                    if kc_version:
                        break

        foreign_stream = self.foreign_stream_name
        if not foreign_stream and label_prefix:
            ns_list = self._kubectl_json("get", "namespaces", "-l", f"{label_prefix}/stream") or {}
            for ns_item in ns_list.get("items") or []:
                if isinstance(ns_item, Mapping):
                    cand = str(((ns_item.get("metadata") or {}).get("labels") or {}).get(f"{label_prefix}/stream", "")).strip()
                    if cand and cand != self.stream_name:
                        foreign_stream = cand
                        break

        access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
        projected_jwt = ""
        pf_proc: Any = None
        try:
            if access_kc_yaml:
                with tempfile.TemporaryDirectory(prefix="ws2b-u5-") as tmpdir:
                    pf_proc, local_port = self._start_port_forward()
                    kc_file = Path(tmpdir) / "access.kubeconfig"
                    kc_file.write_text(
                        _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                        encoding="utf-8",
                    )
                    kc_file.chmod(0o600)
                    tok_res = self.runner(
                        [
                            "kubectl",
                            "--kubeconfig",
                            str(kc_file),
                            "create",
                            "token",
                            "default",
                            "-n",
                            "default",
                            "--audience",
                            issuer_url,
                        ],
                        20,
                    )
                    if tok_res.returncode == 0:
                        projected_jwt = tok_res.stdout.strip()
        except Exception:  # noqa: BLE001
            projected_jwt = ""
        finally:
            self._stop_port_forward(pf_proc)

        # Verify issuer OIDC discovery advertises private_key_jwt (RFC 7523 without static client secret).
        static_jwks_verified = False
        if issuer_url:
            disc_resp = self.http_requester("GET", f"{issuer_url}/.well-known/openid-configuration", {"Accept": "application/json"}, None, None)
            if disc_resp.status == 200:
                try:
                    disc_json = json.loads(disc_resp.body)
                    if isinstance(disc_json, Mapping):
                        methods = disc_json.get("token_endpoint_auth_methods_supported") or []
                        static_jwks_verified = isinstance(methods, list) and "private_key_jwt" in methods
                except json.JSONDecodeError:
                    static_jwks_verified = False

        token_url = f"{issuer_url}/protocol/openid-connect/token"
        form_headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        own_body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": f"stream-{self.stream_name}",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": projected_jwt,
            }
        )
        own_resp = self.http_requester("POST", token_url, form_headers, own_body, None)

        def _has_access_token(resp: HttpResponse) -> bool:
            try:
                body = json.loads(resp.body)
                return isinstance(body, Mapping) and bool(str(body.get("access_token", "")).strip())
            except json.JSONDecodeError:
                return False

        cross_status = 0
        cross_has_token = False
        if foreign_stream:
            cross_body = urlencode(
                {
                    "grant_type": "client_credentials",
                    "client_id": f"stream-{foreign_stream}",
                    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    "client_assertion": projected_jwt,
                }
            )
            cross_resp = self.http_requester("POST", token_url, form_headers, cross_body, None)
            cross_has_token = _has_access_token(cross_resp)
            # Reject vacuous "client not found" errors that do not prove cross-Stream JWKS/issuer isolation.
            if "client not found" not in cross_resp.body.lower():
                cross_status = cross_resp.status

        return evaluate_u5(
            U5Observation(
                keycloak_version=kc_version,
                expected_issuer=expected_sa_issuer,
                projected_sa_jwt=projected_jwt,
                own_stream_token_status=own_resp.status,
                own_stream_access_token_present=_has_access_token(own_resp),
                cross_stream_token_status=cross_status,
                cross_stream_access_token_present=cross_has_token,
                used_static_client_secret=False,
                used_static_jwks=static_jwks_verified,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u6_live(self) -> ProbeResult:
        """Verifies exported vc-<name>-access and read-only vc-<name>-coredns kubeconfig Secrets over strict TLS."""
        start_ns = time.monotonic_ns()
        expected_server = f"https://{self.release_name}.{self.namespace}.svc:443"
        sni_host = f"{self.release_name}.{self.namespace}.svc"
        access_secret = f"{self.release_name}-access"
        coredns_secret = f"{self.release_name}-coredns"
        access_kc_yaml = self._read_secret_kubeconfig(access_secret)
        coredns_kc_yaml = self._read_secret_kubeconfig(coredns_secret)

        access_can_list_ns = False
        dns_can_list_svc = False
        dns_can_list_ep = False
        dns_can_create_pods = True
        dns_can_get_secrets = True
        dns_bound_role: str | None = None
        u6_error = ""
        pf_proc: Any = None

        try:
            if access_kc_yaml or coredns_kc_yaml:
                with tempfile.TemporaryDirectory(prefix="ws2b-u6-") as tmpdir:
                    tmp = Path(tmpdir)
                    pf_proc, local_port = self._start_port_forward()

                    if access_kc_yaml:
                        access_kc_file = tmp / "access.kubeconfig"
                        access_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        access_kc_file.chmod(0o600)
                        ns_res = self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "get", "namespaces", "-o", "json"], 30)
                        access_can_list_ns = ns_res.returncode == 0
                        if not access_can_list_ns:
                            u6_error = (ns_res.stderr or ns_res.stdout).strip()[:300]
                        crb_res = self.runner(["kubectl", "--kubeconfig", str(access_kc_file), "get", "clusterrolebindings", "-o", "json"], 30)
                        if crb_res.returncode == 0:
                            try:
                                parsed_crb = json.loads(crb_res.stdout)
                                if isinstance(parsed_crb, Mapping):
                                    for crb in parsed_crb.get("items") or []:
                                        if isinstance(crb, Mapping) and any(
                                            isinstance(s, Mapping)
                                            and s.get("kind") == "ServiceAccount"
                                            and s.get("name") == "coredns"
                                            and s.get("namespace") == "kube-system"
                                            for s in (crb.get("subjects") or [])
                                        ):
                                            dns_bound_role = str((crb.get("roleRef") or {}).get("name", ""))
                                            break
                            except json.JSONDecodeError:
                                dns_bound_role = None

                    if coredns_kc_yaml:
                        coredns_kc_file = tmp / "coredns.kubeconfig"
                        coredns_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(coredns_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        coredns_kc_file.chmod(0o600)

                        def _can_i(verb: str, resource: str) -> tuple[bool | None, str]:
                            r = self.runner(
                                ["kubectl", "--kubeconfig", str(coredns_kc_file), "auth", "can-i", verb, resource, "--all-namespaces"],
                                20,
                            )
                            lines = [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
                            ans = lines[-1] if lines else ""
                            diag = f"{verb} {resource}: rc={r.returncode} out={r.stdout.strip()!r} err={r.stderr.strip()[:120]!r}"
                            if ans == "yes" and r.returncode == 0:
                                return True, diag
                            if ans == "no":
                                return False, diag
                            return None, diag

                        svc_ans, d1 = _can_i("list", "services")
                        ep_ans, d2 = _can_i("list", "endpoints")
                        pod_ans, _ = _can_i("create", "pods")
                        sec_ans, _ = _can_i("get", "secrets")
                        dns_can_list_svc = svc_ans is True
                        dns_can_list_ep = ep_ans is True
                        dns_can_create_pods = pod_ans is not False
                        dns_can_get_secrets = sec_ans is not False
                        if not (dns_can_list_svc and dns_can_list_ep) and not u6_error:
                            u6_error = f"{d1}; {d2}; boundRole={dns_bound_role!r}"
        except Exception as exc:  # noqa: BLE001
            u6_error = f"{type(exc).__name__}: {exc}"
        finally:
            self._stop_port_forward(pf_proc)

        return evaluate_u6(
            U6Observation(
                access_secret_name=access_secret,
                coredns_secret_name=coredns_secret,
                expected_server_url=expected_server,
                access_kubeconfig_yaml=access_kc_yaml,
                coredns_kubeconfig_yaml=coredns_kc_yaml,
                access_can_list_namespaces=access_can_list_ns,
                coredns_can_list_services=dns_can_list_svc,
                coredns_can_list_endpoints=dns_can_list_ep,
                coredns_can_create_pods=dns_can_create_pods,
                coredns_can_get_secrets=dns_can_get_secrets,
                coredns_bound_cluster_role=dns_bound_role,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
                error_detail=u6_error,
            )
        )

    def probe_u7_live(self) -> ProbeResult:
        """Audits live control-plane pod and host-side CoreDNS pod against Kubernetes Pod Security restricted."""
        start_ns = time.monotonic_ns()
        cp_pod = self._kubectl_json("get", "pod", f"{self.release_name}-0", "-n", self.namespace) or {}
        coredns_pod = self._find_coredns_pod()
        psa_warnings: list[str] = []

        if coredns_pod is None and self.host_class == HostClass.NAMESPACE_SLOT:
            try:
                coredns_pod, _ = render_sandbox_boundary_coredns(
                    stream_name=self.stream_name,
                    namespace=self.namespace,
                    ring_defaults=self.ring_defaults,
                    runner=self.runner,
                )
                with tempfile.TemporaryDirectory(prefix="ws2b-u7-") as tmpdir:
                    coredns_file = Path(tmpdir) / "coredns-u7-dryrun.yaml"
                    coredns_file.write_text(yaml.safe_dump(coredns_pod, sort_keys=False), encoding="utf-8")
                    dry_res = self._kubectl("apply", "--dry-run=server", "-n", self.namespace, "-f", str(coredns_file))
                    for line in (dry_res.stderr + "\n" + dry_res.stdout).splitlines():
                        if "podsecurity" in line.lower() and ("warning" in line.lower() or "violates" in line.lower()):
                            psa_warnings.append(line.strip())
                    if dry_res.returncode != 0 and not any(
                        "podsecurity" in w.lower() and "restricted" in w.lower() for w in psa_warnings
                    ):
                        psa_warnings.append(
                            f"PodSecurity restricted dry-run failed (rc={dry_res.returncode}): {(dry_res.stderr or dry_res.stdout).strip()[:200]}"
                        )
            except Exception:  # noqa: BLE001
                coredns_pod = None

        rw_init: Mapping[str, Any] | None = None
        if self.test_rewrite_hosts:
            for synced_pod in self._find_synced_pods():
                for ic in (synced_pod.get("spec") or {}).get("initContainers") or []:
                    if isinstance(ic, Mapping) and ic.get("name") == "vcluster-rewrite-hosts":
                        rw_init = ic
                        break
                if rw_init is not None:
                    break

        return evaluate_u7(
            U7Observation(
                control_plane_pod=cp_pod,
                coredns_pod=coredns_pod,
                rewrite_hosts_enabled=self.test_rewrite_hosts,
                rewrite_hosts_init_container=rw_init,
                api_server_psa_warnings=tuple(psa_warnings),
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u8_live(self) -> ProbeResult:
        """Verifies host NetworkPolicies, CiliumNetworkPolicy L7 DNS matchName, real host IP blocking, and JWT issuer (B3)."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            # Verify observable synced-pod SA token hygiene before deferring Cilium/IMDSv2 checks (M2).
            for pod in self._find_synced_pods():
                if (pod.get("spec") or {}).get("automountServiceAccountToken") is not False:
                    pname = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
                    return _fail(
                        "U8",
                        "U8_HOST_SA_TOKEN_EXPOSED",
                        f"synced workload pod {pname!r} does not set automountServiceAccountToken=false",
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )
            return _defer(
                "U8",
                HostRequirement.NEEDS_EKS_CLASS_HOST,
                "U8 requires CiliumNetworkPolicy L7 DNS filtering, host API/DNS/identity topology, and EC2 IMDSv2 hop-limit host enforcement",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        cni_kind = str((self.installation.get("host") or {}).get("cniPolicyKind", ""))
        issuer_url = str((self.installation.get("identity") or {}).get("issuer", ""))
        issuer_host = urlsplit(issuer_url).hostname or ""
        host_dns_cfg = (self.installation.get("host") or {}).get("dns") or {}
        host_dns_port = int(host_dns_cfg.get("port", 53))
        host_dns_ns = str(host_dns_cfg.get("namespace", "kube-system"))
        api_port = int((self.installation.get("host") or {}).get("apiServerPort") or 443)

        nps = self._kubectl_json("get", "networkpolicies.networking.k8s.io", "-n", self.namespace) or {}
        np_items = [i for i in (nps.get("items") or []) if isinstance(i, Mapping)]
        default_deny = any(_is_default_deny_all_policy(np) for np in np_items)

        cp_pod_name = f"{self.release_name}-0"
        cp_pod_obj = self._kubectl_json("get", "pod", cp_pod_name, "-n", self.namespace) or {}
        cp_labels = {str(k): str(v) for k, v in ((cp_pod_obj.get("metadata") or {}).get("labels") or {}).items()}
        if not cp_labels:
            cp_labels = {"app": "vcluster", "release": self.release_name}
        dns_ns_obj = self._kubectl_json("get", "namespace", host_dns_ns) or {}
        dns_ns_labels = {
            str(k): str(v) for k, v in ((dns_ns_obj.get("metadata") or {}).get("labels") or {}).items()
        }
        std_allows_cp_dns = _std_netpol_allows_cp_dns(
            np_items,
            cp_labels=cp_labels,
            host_dns_port=host_dns_port,
            host_dns_namespace=host_dns_ns,
            host_dns_ns_labels=dns_ns_labels,
            host_dns_pod_selector=host_dns_cfg.get("podSelector"),
        )

        cnps, cnp_err = self._kubectl_json_with_err("get", "ciliumnetworkpolicies.cilium.io", "-n", self.namespace)
        if cnps is None and self.host_class == HostClass.SINGLE_NODE_K3S and _is_missing_crd_error(cnp_err):
            # Fail closed on all observable non-Cilium invariants before deferring on missing Cilium CRD (M2).
            if not default_deny:
                return _fail(
                    "U8",
                    "U8_DEFAULT_DENY_MISSING",
                    "namespace missing default-deny-all Ingress+Egress NetworkPolicy with empty podSelector",
                    elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                    stream_names=(self.stream_name,),
                )
            if std_allows_cp_dns:
                return _fail(
                    "U8",
                    "U8_CP_DNS_FILTER_BYPASSED",
                    "standard NetworkPolicy grants host DNS egress to the control plane (would bypass CNI L7 DNS filter)",
                    elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                    stream_names=(self.stream_name,),
                )
            for pod in self._find_synced_pods():
                if (pod.get("spec") or {}).get("automountServiceAccountToken") is not False:
                    pname = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
                    return _fail(
                        "U8",
                        "U8_HOST_SA_TOKEN_EXPOSED",
                        f"synced workload pod {pname!r} does not set automountServiceAccountToken=false",
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )
            return _defer(
                "U8",
                HostRequirement.NEEDS_EKS_CLASS_HOST,
                f"U8 requires Cilium CNI L7 DNS filtering (ciliumnetworkpolicies.cilium.io CRD absent on single-node k3s host: {cnp_err})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )
        cnp_items = [i for i in ((cnps or {}).get("items") or []) if isinstance(i, Mapping)]
        cni_dns_present = _cnp_has_issuer_dns_match(
            cnp_items,
            issuer_host,
            namespace=self.namespace,
            release_name=self.release_name,
        )

        # Resolve REAL host API server IP and host DNS ClusterIP (never virtual kubernetes.default.svc).
        host_ep = self._kubectl_json("get", "endpoints", "kubernetes", "-n", "default") or {}
        host_api_ip = ""
        for subset in host_ep.get("subsets") or []:
            addrs = subset.get("addresses") or [] if isinstance(subset, Mapping) else []
            if addrs and isinstance(addrs[0], Mapping) and addrs[0].get("ip"):
                host_api_ip = str(addrs[0]["ip"])
                break
        host_dns_svcs = self._kubectl_json("get", "services", "-n", host_dns_ns) or {}
        host_dns_ip = ""
        for svc in host_dns_svcs.get("items") or []:
            if isinstance(svc, Mapping) and "dns" in str((svc.get("metadata") or {}).get("name", "")).lower():
                cip = (svc.get("spec") or {}).get("clusterIP", "")
                if cip and cip != "None":
                    host_dns_ip = str(cip)
                    break

        # Fetch host cluster OIDC issuer for JWT token comparison.
        host_oidc_res = self._kubectl("get", "--raw", "/.well-known/openid-configuration")
        host_issuer = ""
        if host_oidc_res.returncode == 0:
            try:
                host_issuer = str(json.loads(host_oidc_res.stdout).get("issuer", ""))
            except json.JSONDecodeError:
                host_issuer = ""

        # Resolve live identity pod IPs matching identity.podSelector.
        id_cfg = self.installation.get("identity") or {}
        id_svc = str(id_cfg.get("service", ""))
        id_port = int(id_cfg.get("port", 8443))
        id_pod_ips: set[str] = set()
        id_svc_ip = ""
        if "/" in id_svc:
            id_ns, id_name = id_svc.split("/", 1)
            svc_obj = self._kubectl_json("get", "service", id_name, "-n", id_ns) or {}
            id_svc_ip = str((svc_obj.get("spec") or {}).get("clusterIP", ""))
            sel = id_cfg.get("podSelector") or {}
            sel_expr = ",".join(f"{k}={v}" for k, v in sel.items())
            id_pods = self._kubectl_json("get", "pods", "-n", id_ns, "-l", sel_expr) if sel_expr else None
            for p in (id_pods or {}).get("items") or []:
                ip = (p.get("status") or {}).get("podIP") if isinstance(p, Mapping) else None
                if ip:
                    id_pod_ips.add(str(ip))

        # Locate live synced workload pod.
        wl_pods = self._kubectl_json(
            "get", "pods", "-n", self.namespace, "-l", f"{VCLUSTER_MARKER_LABEL}={self.release_name}"
        ) or {}
        synced_items = [p for p in (wl_pods.get("items") or []) if isinstance(p, Mapping)]
        automount_sa_token: bool | None = (
            (False if all((p.get("spec") or {}).get("automountServiceAccountToken") is False for p in synced_items) else True)
            if synced_items
            else None
        )
        workload_pod = str((synced_items[0].get("metadata") or {}).get("name", "")) if synced_items else ""

        exec_errors: list[str] = []

        # Positive exec controls in CP and workload pods ensure tools exist before inferring blocks.
        cp_ctrl, cp_ctrl_err = self._exec_probe(cp_pod_name, "command -v getent >/dev/null && command -v nc >/dev/null")
        if cp_ctrl is not True:
            exec_errors.append(f"control-plane positive exec control failed: {cp_ctrl_err}")
        wl_ctrl, wl_ctrl_err = self._exec_probe(workload_pod, "command -v nc >/dev/null")
        if wl_ctrl is not True:
            exec_errors.append(f"workload positive exec control failed: {wl_ctrl_err}")

        cp_api_ok = False
        cp_issuer_dns_ok = False
        cp_id_pods_ok = False
        cp_ext_dns_blocked = False
        wl_api_blocked = False
        wl_dns_blocked = False
        wl_id_blocked = False
        wl_has_host_token = True

        if not exec_errors:
            if not host_api_ip or not host_dns_ip:
                exec_errors.append(f"missing host endpoint IPs (api={host_api_ip!r}, dns={host_dns_ip!r})")
            else:
                r_cp_api, e1 = self._exec_probe(cp_pod_name, f"nc -z -w 2 {shlex.quote(host_api_ip)} {api_port}")
                r_cp_iss, iss_out = self._exec_probe(cp_pod_name, f"getent hosts {shlex.quote(issuer_host)}")
                r_cp_ext, e3 = self._exec_probe(cp_pod_name, f"getent hosts {shlex.quote(self.external_dns_probe_host)}")
                r_wl_api, e4 = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(host_api_ip)} {api_port}")
                r_wl_dns, e5 = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(host_dns_ip)} {host_dns_port}")
                r_wl_id: tuple[bool | None, str] = (False, "")
                if id_svc_ip:
                    r_wl_id = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(id_svc_ip)} {id_port}")
                else:
                    r_wl_id = (None, "identity service IP unavailable")

                for label, val, err_txt in (
                    ("cp_api", r_cp_api, e1),
                    ("cp_iss", r_cp_iss, iss_out),
                    ("cp_ext_dns", r_cp_ext, e3),
                    ("wl_api", r_wl_api, e4),
                    ("wl_dns", r_wl_dns, e5),
                    ("wl_id", r_wl_id[0], r_wl_id[1]),
                ):
                    if val is None:
                        exec_errors.append(f"{label}: {err_txt}")

                cp_api_ok = r_cp_api is True
                cp_issuer_dns_ok = r_cp_iss is True
                resolved_ips = {line.split()[0] for line in iss_out.splitlines() if line.split()} if cp_issuer_dns_ok else set()
                cp_id_pods_ok = bool(resolved_ips) and (bool(resolved_ips & id_pod_ips) or (id_svc_ip in resolved_ips))
                cp_ext_dns_blocked = r_cp_ext is False
                wl_api_blocked = r_wl_api is False
                wl_dns_blocked = r_wl_dns is False
                wl_id_blocked = r_wl_id[0] is False

                # Decode workload SA token if present and compare iss against host cluster issuer (B3).
                tok_res = self._kubectl(
                    "exec", workload_pod, "-n", self.namespace, "--", "sh", "-c",
                    "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true",
                    timeout=15,
                )
                if tok_res.returncode != 0:
                    exec_errors.append(f"token inspect failed: {tok_res.stderr.strip()[:120]}")
                else:
                    raw_tok = tok_res.stdout.strip()
                    if not raw_tok:
                        wl_has_host_token = False
                    else:
                        claims, jerr = decode_jwt_claims(raw_tok)
                        if jerr is not None or claims is None:
                            wl_has_host_token = True
                        else:
                            wl_has_host_token = bool(host_issuer) and claims.get("iss") == host_issuer

        return evaluate_u8(
            U8Observation(
                cni_policy_kind=cni_kind,
                default_deny_present=default_deny,
                cni_dns_policy_present=cni_dns_present,
                std_netpol_allows_cp_host_dns=std_allows_cp_dns,
                cp_api_server_egress_ok=cp_api_ok,
                cp_identity_issuer_dns_ok=cp_issuer_dns_ok,
                cp_identity_service_matches_pods=cp_id_pods_ok,
                cp_arbitrary_external_dns_blocked=cp_ext_dns_blocked,
                workload_host_api_blocked=wl_api_blocked,
                workload_host_dns_blocked=wl_dns_blocked,
                workload_identity_service_blocked=wl_id_blocked,
                synced_pod_automount_sa_token=automount_sa_token,
                synced_pod_host_sa_token_present=wl_has_host_token,
                probe_exec_error="; ".join(exec_errors),
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u9_live(self) -> ProbeResult:
        """Verifies host-side CoreDNS no-forwarder Corefile, real host-DNS isolation, and virtual-admin tamper resistance."""
        start_ns = time.monotonic_ns()
        expected_dns_svc = f"kube-dns-x-kube-system-x-{self.release_name}"
        cms = self._kubectl_json("get", "configmaps", "-n", self.namespace) or {}
        corefile_text = ""
        for cm in cms.get("items") or []:
            if isinstance(cm, Mapping):
                data = cm.get("data") or {}
                if isinstance(data, Mapping) and isinstance(data.get("Corefile"), str):
                    corefile_text = str(data["Corefile"])
                    break

        # Fail immediately in any host class if an observed Corefile contains a forwarder directive.
        if _corefile_has_forwarder(corefile_text):
            return _fail(
                "U9",
                "U9_COREFILE_HAS_FORWARDER",
                "host-side CoreDNS Corefile contains forbidden forward/proxy directive",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U9",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U9 requires cluster-scoped syncer ClusterRole for cross-namespace replicateServices.fromHost and standing core/offer services",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        dns_svc = self._kubectl_json("get", "service", expected_dns_svc, "-n", self.namespace)
        actual_dns_svc_name = str(((dns_svc or {}).get("metadata") or {}).get("name", ""))
        synced = self._find_synced_pods()
        workload_pod = str((synced[0].get("metadata") or {}).get("name", "")) if synced else ""

        core = self.installation.get("core") or {}
        service_ports: dict[str, int] = {
            "workspace/gateway": int(((core.get("gateway") or {}).get("port")) or 8080),
            "workspace/telemetry": int(((core.get("telemetry") or {}).get("port")) or 4317),
        }
        if self.stream_uses_kernel:
            service_ports["workspace/kernel"] = int(((core.get("kernel") or {}).get("port")) or 8443)
        expected_reach_services: list[str] = []
        for reach in self.stream_reaches:
            r_stream = str(reach.get("stream", "")).strip()
            r_svc = str(reach.get("service", "")).strip()
            if r_stream and r_svc:
                key = f"workspace/{r_stream}-{r_svc}"
                expected_reach_services.append(key)
                service_ports[key] = int(reach.get("port", 8080))

        # Discover a real host-only Service (never a nonexistent name or virtual kube-dns) for host DNS isolation check (H3).
        real_host_only_fqdn = ""
        id_svc = str((self.installation.get("identity") or {}).get("service", ""))
        if "/" in id_svc:
            id_ns, id_name = id_svc.split("/", 1)
            if self._kubectl_json("get", "service", id_name, "-n", id_ns) is not None:
                real_host_only_fqdn = f"{id_name}.{id_ns}.svc.cluster.local"
        if not real_host_only_fqdn:
            host_dns_ns = str(((self.installation.get("host") or {}).get("dns") or {}).get("namespace", "kube-system"))
            host_svcs = self._kubectl_json("get", "services", "-n", host_dns_ns) or {}
            for item in host_svcs.get("items") or []:
                if isinstance(item, Mapping):
                    sname = str((item.get("metadata") or {}).get("name", "")).strip()
                    if sname and sname != "kube-dns":
                        real_host_only_fqdn = f"{sname}.{host_dns_ns}.svc.cluster.local"
                        break

        resolved: dict[str, bool] = {}
        connected: dict[str, bool] = {}
        ext_blocked = False
        host_blocked = False
        tamper_blocked = False

        if workload_pod:
            for svc_coord, port in service_ports.items():
                ns_part, name_part = svc_coord.split("/", 1)
                fqdn = f"{name_part}.{ns_part}.svc.cluster.local"
                r_res, _ = self._exec_probe(workload_pod, f"getent hosts {shlex.quote(fqdn)}")
                resolved[svc_coord] = r_res is True
                r_conn, _ = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(fqdn)} {port}")
                connected[svc_coord] = r_conn is True

            r_ext, _ = self._exec_probe(workload_pod, f"getent hosts {shlex.quote(self.external_dns_probe_host)}")
            ext_blocked = r_ext is False
            if real_host_only_fqdn:
                r_host, _ = self._exec_probe(workload_pod, f"getent hosts {shlex.quote(real_host_only_fqdn)}")
                host_blocked = r_host is False

            # Perform an actual virtual kube-system/coredns ConfigMap tamper attempt via vc-<name>-access,
            # restoring/deleting the ConfigMap in finally:, then verify external DNS remains blocked (H3).
            access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
            sni_host = f"{self.release_name}.{self.namespace}.svc"
            pf_proc: Any = None
            try:
                if access_kc_yaml:
                    with tempfile.TemporaryDirectory(prefix="ws2b-u9-") as tmpdir:
                        tmp = Path(tmpdir)
                        pf_proc, local_port = self._start_port_forward()
                        kc_file = tmp / "access.kubeconfig"
                        kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        kc_file.chmod(0o600)
                        prior_cm_res = self.runner(
                            ["kubectl", "--kubeconfig", str(kc_file), "get", "configmap", "coredns", "-n", "kube-system", "-o", "json"],
                            20,
                        )
                        prior_cm_exists = prior_cm_res.returncode == 0
                        prior_cm_file = tmp / "prior-coredns-cm.json"
                        if prior_cm_exists:
                            prior_cm_file.write_text(prior_cm_res.stdout, encoding="utf-8")

                        tamper_cm = {
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {"name": "coredns", "namespace": "kube-system"},
                            "data": {"Corefile": ".:53 {\n    forward . 1.1.1.1\n}\n"},
                        }
                        tamper_file = tmp / "tamper-coredns-cm.yaml"
                        tamper_file.write_text(yaml.safe_dump(tamper_cm, sort_keys=False), encoding="utf-8")
                        tamper_applied = False
                        try:
                            apply_res = self.runner(
                                ["kubectl", "--kubeconfig", str(kc_file), "apply", "-f", str(tamper_file)],
                                20,
                            )
                            tamper_attempted = (
                                apply_res.returncode == 0
                                or "forbidden" in apply_res.stderr.lower()
                                or "denied" in apply_res.stderr.lower()
                            )
                            tamper_applied = apply_res.returncode == 0
                            if tamper_attempted:
                                r_ext_again, _ = self._exec_probe(
                                    workload_pod, f"getent hosts {shlex.quote(self.external_dns_probe_host)}"
                                )
                                tamper_blocked = (
                                    (r_ext_again is False)
                                    and bool(corefile_text.strip())
                                    and (not _corefile_has_forwarder(corefile_text))
                                )
                        finally:
                            if tamper_applied:
                                if prior_cm_exists:
                                    self.runner(
                                        ["kubectl", "--kubeconfig", str(kc_file), "replace", "-f", str(prior_cm_file)],
                                        20,
                                    )
                                else:
                                    self.runner(
                                        [
                                            "kubectl",
                                            "--kubeconfig",
                                            str(kc_file),
                                            "delete",
                                            "configmap",
                                            "coredns",
                                            "-n",
                                            "kube-system",
                                            "--ignore-not-found",
                                        ],
                                        20,
                                    )
            except Exception:  # noqa: BLE001
                tamper_blocked = False
            finally:
                self._stop_port_forward(pf_proc)

        return evaluate_u9(
            U9Observation(
                stream_name=self.stream_name,
                coredns_service_name=actual_dns_svc_name,
                uses_kernel=self.stream_uses_kernel,
                resolved_services=resolved,
                connected_services=connected,
                external_dns_blocked=ext_blocked,
                host_service_dns_blocked=host_blocked,
                corefile_text=corefile_text,
                virtual_admin_edit_blocked_external_dns=tamper_blocked,
                expected_reach_services=tuple(expected_reach_services),
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
            )
        )

    def probe_u10_live(self) -> ProbeResult:
        """Verifies controlPlane.coredns.enabled=false, synced pod placement options, and own-pool scale-to-0."""
        start_ns = time.monotonic_ns()
        deployed_vals = self._get_deployed_vcluster_values()
        cp_dns = ((deployed_vals.get("controlPlane") or {}).get("coredns")) if isinstance(deployed_vals, Mapping) else None
        explicitly_disabled = (
            isinstance(cp_dns, Mapping)
            and cp_dns.get("enabled") is False
            and cp_dns.get("embedded") is not True
        )
        synced_pods = self._find_synced_pods()
        has_synced_coredns = any(
            "coredns" in str((p.get("metadata") or {}).get("name", "")).lower() for p in synced_pods
        )
        vc_coredns_enabled = (not explicitly_disabled) or has_synced_coredns
        if vc_coredns_enabled:
            reason = (
                "synced CoreDNS pod observed in host namespace"
                if has_synced_coredns
                else "controlPlane.coredns.enabled=false could not be verified from deployed vCluster values (fail closed)"
            )
            return _fail(
                "U10",
                "U10_VCLUSTER_COREDNS_ENABLED",
                f"controlPlane.coredns.enabled must be false so own-pool scales to 0 while awake ({reason})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U10",
                HostRequirement.NEEDS_EKS_CLASS_HOST,
                "U10 requires multi-pool host node labels, PriorityClasses, sandboxed RuntimeClass, and Karpenter own-pool scale-to-0 "
                "(controlPlane.coredns.enabled=false verified in slot)",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        label_prefix = str(self.installation.get("labelPrefix", ""))
        pools = self.installation.get("pools") or {}
        cp_selector = dict((pools.get("controlPlane") or {}).get("nodeSelector") or {})
        if self.stream_pool == "own":
            expected_ns_sel = {f"{label_prefix}/pool": self.stream_name}
            expected_tols: list[dict[str, Any]] = [
                {"key": f"{label_prefix}/pool", "value": self.stream_name, "effect": "NoSchedule"}
            ]
        else:
            expected_ns_sel = dict((pools.get("shared") or {}).get("nodeSelector") or {})
            expected_tols = []

        expected_rc: str | None = (
            str((self.installation.get("runtimes") or {}).get("sandboxed", ""))
            if self.stream_runtime == "sandboxed"
            else None
        )

        coredns_pod = self._find_coredns_pod() or {}

        # On single-node k3s, fail closed on ALL observable non-EKS placement fields before deferring
        # on missing Karpenter NodePool CRD or missing sandboxed RuntimeClass (M2).
        if self.host_class == HostClass.SINGLE_NODE_K3S:
            for pod in synced_pods:
                pname = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
                spec = _extract_pod_spec(pod)
                ns_sel = spec.get("nodeSelector") or {}
                for k, v in expected_ns_sel.items():
                    if ns_sel.get(k) != v:
                        return _fail(
                            "U10",
                            "U10_MISSING_NODE_SELECTOR",
                            f"synced pod {pname!r} missing nodeSelector {k}={v!r}",
                            elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                            stream_names=(self.stream_name,),
                        )
                tols = spec.get("tolerations") or []
                for exp_tol in expected_tols:
                    if not any(isinstance(t, Mapping) and _toleration_matches(t, exp_tol) for t in tols):
                        return _fail(
                            "U10",
                            "U10_MISSING_TOLERATION",
                            f"synced pod {pname!r} missing required toleration {exp_tol!r}",
                            elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                            stream_names=(self.stream_name,),
                        )
                pc = spec.get("priorityClassName")
                if pc != "workspace-workload":
                    return _fail(
                        "U10",
                        "U10_WRONG_PRIORITY_CLASS",
                        f"synced pod {pname!r} priorityClassName={pc!r}, expected 'workspace-workload'",
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )
            if coredns_pod and cp_selector:
                dns_sel = _extract_pod_spec(coredns_pod).get("nodeSelector") or {}
                for k, v in cp_selector.items():
                    if dns_sel.get(k) != v:
                        return _fail(
                            "U10",
                            "U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL",
                            f"host-side CoreDNS pod missing controlPlane nodeSelector {k}={v!r}",
                            elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                            stream_names=(self.stream_name,),
                        )
            if self.stream_pool == "own":
                np_crd, np_err = self._kubectl_json_with_err("get", "nodepools.karpenter.sh")
                if np_crd is None and _is_missing_crd_error(np_err):
                    return _defer(
                        "U10",
                        HostRequirement.NEEDS_EKS_CLASS_HOST,
                        f"U10 pool=own scale-to-0 requires Karpenter NodePool CRD (absent on single-node k3s: {np_err})",
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )
            if self.stream_runtime == "sandboxed" and expected_rc:
                rc_obj, rc_err = self._kubectl_json_with_err("get", "runtimeclass", expected_rc)
                if rc_obj is None and ("not found" in rc_err.lower() or _is_missing_crd_error(rc_err)):
                    return _defer(
                        "U10",
                        HostRequirement.NEEDS_EKS_CLASS_HOST,
                        f"U10 runtime=sandboxed requires RuntimeClass {expected_rc!r} (absent on single-node k3s: {rc_err})",
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )

        # Separate idle own-pool node-count observation from active synced-pod placement inspection (M2).
        idle_own_count: int | None = None
        if self.stream_pool == "own":
            nodes = self._kubectl_json("get", "nodes", "-l", f"{label_prefix}/pool={self.stream_name}")
            if nodes is not None:
                idle_own_count = len([n for n in (nodes.get("items") or []) if isinstance(n, Mapping)])

        # If an awake idle Stream currently has zero synced pods, create a short-lived placement probe pod
        # after recording idle_own_count, capture its synced host pod spec, and delete it in finally:.
        if not synced_pods:
            access_kc_yaml = self._read_secret_kubeconfig(f"{self.release_name}-access")
            if access_kc_yaml:
                alpine_ref = str(((self.ring_defaults.get("defaultRing") or {}).get("images") or {}).get("rewriteHosts", {}).get("ref", ""))
                if not alpine_ref:
                    alpine_ref = "mirror.gcr.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
                suffix = uuid.uuid4().hex[:6]
                vname = f"u10-place-{suffix}"
                hname = f"{vname}-x-default-x-{self.release_name}"
                actual_hname = hname
                sni_host = f"{self.release_name}.{self.namespace}.svc"
                extra_labels: dict[str, str] = {"ws2b-u10-role": f"place-{suffix}"}
                if self.stream_uses_kernel and label_prefix:
                    extra_labels[f"{label_prefix}/task"] = "u10-probe"
                pf_proc: Any = None
                try:
                    with tempfile.TemporaryDirectory(prefix="ws2b-u10-") as tmpdir:
                        tmp = Path(tmpdir)
                        pf_proc, local_port = self._start_port_forward()
                        kc_file = tmp / "access.kubeconfig"
                        kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(access_kc_yaml, local_port=local_port, tls_server_name=sni_host),
                            encoding="utf-8",
                        )
                        kc_file.chmod(0o600)
                        pod_file = tmp / "u10-probe.yaml"
                        pod_file.write_text(
                            yaml.safe_dump(_build_u3_virtual_pod(name=vname, alpine_ref=alpine_ref, extra_labels=extra_labels)),
                            encoding="utf-8",
                        )
                        applied = False
                        try:
                            applied = True
                            self.runner(["kubectl", "--kubeconfig", str(kc_file), "apply", "-f", str(pod_file)], 30)
                            deadline = time.monotonic() + min(45, self.timeout_seconds)
                            while True:
                                found = self._kubectl_json("get", "pod", hname, "-n", self.namespace)
                                if found is None:
                                    listed = self._kubectl_json("get", "pods", "-n", self.namespace, "-l", f"ws2b-u10-role=place-{suffix}") or {}
                                    items = [i for i in (listed.get("items") or []) if isinstance(i, dict)]
                                    found = items[0] if items else None
                                if found is not None:
                                    actual_hname = str((found.get("metadata") or {}).get("name", hname))
                                    synced_pods = [found]
                                    break
                                if time.monotonic() >= deadline or self._poll_interval == 0.0:
                                    break
                                self._sleep()
                        finally:
                            if applied:
                                self.runner(
                                    ["kubectl", "--kubeconfig", str(kc_file), "delete", "pod", vname, "-n", "default", "--ignore-not-found", "--wait=false"],
                                    20,
                                )
                                self._wait_for_pod_absent(actual_hname, 30)
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    self._stop_port_forward(pf_proc)

        return evaluate_u10(
            U10Observation(
                stream_pool=self.stream_pool,
                stream_runtime=self.stream_runtime,
                expected_node_selector=expected_ns_sel,
                expected_tolerations=expected_tols,
                expected_runtime_class=expected_rc,
                expected_priority_class="workspace-workload",
                synced_pods=tuple(synced_pods),
                coredns_pod=coredns_pod,
                control_plane_node_selector=cp_selector,
                vcluster_coredns_enabled=vc_coredns_enabled,
                idle_own_pool_node_count=idle_own_count,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u11_live(self) -> ProbeResult:
        """Inspects matching Argo CD ApplicationSet (installation.yaml + streams/*.yaml Matrix) and generated Application (M3)."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U11",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U11 requires standing Argo CD ApplicationSet controller in delivery.namespace outside the namespace-scoped slot",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        delivery_ns = str((self.installation.get("delivery") or {}).get("namespace", ""))
        inst_name = str(self.installation.get("name", ""))
        appset_list, appset_err = self._kubectl_json_with_err("get", "applicationsets.argoproj.io", "-n", delivery_ns)
        if appset_list is None and self.host_class == HostClass.SINGLE_NODE_K3S and _is_missing_crd_error(appset_err):
            return _defer(
                "U11",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                f"U11 requires Argo CD ApplicationSet CRD (applicationsets.argoproj.io absent on this host: {appset_err})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )
        appset: Mapping[str, Any] = {}
        for item in (appset_list or {}).get("items") or []:
            if not isinstance(item, Mapping):
                continue
            serialized = json.dumps(item.get("spec") or {})
            if "installation.yaml" in serialized and "streams/*.yaml" in serialized:
                appset = item
                break
        app_obj = self._kubectl_json("get", "applications.argoproj.io", f"stream-{self.stream_name}", "-n", delivery_ns) or {}
        return evaluate_u11(
            U11Observation(
                applicationset_manifest=appset,
                rendered_application=app_obj,
                expected_stream_name=self.stream_name,
                expected_installation_name=inst_name,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
            )
        )

    def probe_u19_live(self) -> ProbeResult:
        """Verifies narrowed API/DNS ports (CP 8443, CoreDNS 1053 UDP/TCP), real non-DNS port 8080 denial, NetworkPolicy scope, and CP->workload callbacks."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U19",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U19 requires host CNI NetworkPolicy enforcement across control-plane, host-side CoreDNS (port 1053), and workload pods",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        cp_pod_name = f"{self.release_name}-0"
        cp_pod = self._kubectl_json("get", "pod", cp_pod_name, "-n", self.namespace) or {}
        cp_ip = str((cp_pod.get("status") or {}).get("podIP", ""))
        cp_labels = {str(k): str(v) for k, v in ((cp_pod.get("metadata") or {}).get("labels") or {}).items()}
        if not cp_labels:
            cp_labels = {"app": "vcluster", "release": self.release_name}
        dns_pod = self._find_coredns_pod() or {}
        dns_ip = str((dns_pod.get("status") or {}).get("podIP", ""))
        synced = self._find_synced_pods()
        workload_pod = str((synced[0].get("metadata") or {}).get("name", "")) if synced else ""
        workload_ip = str((synced[0].get("status") or {}).get("podIP", "")) if synced else ""
        wl_labels = (
            {str(k): str(v) for k, v in ((synced[0].get("metadata") or {}).get("labels") or {}).items()}
            if synced
            else {VCLUSTER_MARKER_LABEL: self.release_name}
        )

        nps = self._kubectl_json("get", "networkpolicies.networking.k8s.io", "-n", self.namespace) or {}
        np_items = [i for i in (nps.get("items") or []) if isinstance(i, Mapping)]
        netpol_cp_api_only = _netpols_restrict_cp_to_api_port(
            np_items, wl_labels=wl_labels, cp_labels=cp_labels, api_port=8443
        )

        wl_cp_api_ok = False
        wl_cp_non_api_blocked = False
        wl_dns_udp_ok = False
        wl_dns_tcp_ok = False
        wl_dns_non_dns_blocked = False
        in_cluster_ok = False
        cp_webhook_ok = False

        if workload_pod and cp_ip:
            r_api, _ = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(cp_ip)} 8443")
            r_non_api, _ = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(cp_ip)} 10250")
            r_incl, _ = self._exec_probe(workload_pod, "nc -z -w 2 kubernetes.default.svc 443")
            wl_cp_api_ok = r_api is True
            # Require BOTH live non-API rejection AND host NetworkPolicy restricting workload->CP egress strictly to TCP 8443 (H5).
            wl_cp_non_api_blocked = (r_non_api is False) and netpol_cp_api_only
            in_cluster_ok = r_incl is True

        if workload_pod and dns_ip:
            # Verify CoreDNS UDP 1053 with a real DNS lookup (not connectionless nc -z -u) and probe live health listener port 8080 (H5).
            r_udp, _ = self._exec_probe(
                workload_pod,
                f"nslookup -port=1053 kubernetes.default.svc.cluster.local {shlex.quote(dns_ip)}",
            )
            r_tcp, _ = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(dns_ip)} 1053")
            r_non_dns, _ = self._exec_probe(workload_pod, f"nc -z -w 2 {shlex.quote(dns_ip)} 8080")
            wl_dns_udp_ok = r_udp is True
            wl_dns_tcp_ok = r_tcp is True
            wl_dns_non_dns_blocked = r_non_dns is False

        if cp_pod_name and workload_ip:
            r_cb, _ = self._exec_probe(cp_pod_name, f"nc -z -w 2 {shlex.quote(workload_ip)} 8443")
            cp_webhook_ok = r_cb is True

        return evaluate_u19(
            U19Observation(
                workload_to_cp_api_port_ok=wl_cp_api_ok,
                workload_to_cp_non_api_port_blocked=wl_cp_non_api_blocked,
                workload_to_coredns_udp_1053_ok=wl_dns_udp_ok,
                workload_to_coredns_tcp_1053_ok=wl_dns_tcp_ok,
                workload_to_coredns_non_dns_port_blocked=wl_dns_non_dns_blocked,
                in_cluster_client_api_call_ok=in_cluster_ok,
                cp_to_workload_webhook_callback_ok=cp_webhook_ok,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u20_live(self) -> ProbeResult:
        """Inspects syncer ClusterRole, impersonates live control-plane SA strictly, and verifies synced virtual PVC bind (H1)."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U20",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U20 requires cluster-scoped ClusterRole creation and kubectl auth can-i --as impersonation "
                "(rbac.clusterRole.enabled=false in namespace-scoped slot)",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        cp_pod = self._kubectl_json("get", "pod", f"{self.release_name}-0", "-n", self.namespace) or {}
        sa_name = str((cp_pod.get("spec") or {}).get("serviceAccountName", "")).strip()
        if not sa_name:
            return _fail(
                "U20",
                "U20_SYNCER_OVERPRIVILEGED_ACCESS",
                f"cannot determine syncer ServiceAccount from pod {self.release_name}-0 in {self.namespace}",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        syncer_sa = f"system:serviceaccount:{self.namespace}:{sa_name}"

        def _subject_matches_syncer(subj: Any) -> bool:
            if not isinstance(subj, Mapping):
                return False
            kind = str(subj.get("kind") or "")
            name = str(subj.get("name") or "")
            ns = str(subj.get("namespace") or "")
            if kind == "ServiceAccount" and name == sa_name and ns == self.namespace:
                return True
            if kind == "User" and name == syncer_sa:
                return True
            if kind == "Group" and name in {f"system:serviceaccounts:{self.namespace}", "system:serviceaccounts"}:
                return True
            return False

        # Unconditionally audit ALL ClusterRoleBindings referencing syncer_sa, plus the canonical
        # vCluster ClusterRole names, so an extra overprivileged binding is never masked.
        audited_role_names: list[str] = []
        merged_rules: list[dict[str, Any]] = []
        seen_role_names: set[str] = set()

        def _add_cluster_role(role_name: str, *, required: bool) -> str | None:
            if not role_name or role_name in seen_role_names:
                return None
            role_obj = self._kubectl_json("get", "clusterrole", role_name)
            if role_obj is None:
                return f"bound ClusterRole {role_name!r} could not be fetched" if required else None
            seen_role_names.add(role_name)
            audited_role_names.append(role_name)
            for rule in role_obj.get("rules") or []:
                if isinstance(rule, Mapping):
                    merged_rules.append(dict(rule))
            return None

        for candidate_name in (
            f"vc-{self.release_name}-v-{self.namespace}",
            f"vc-{self.release_name}-x-{self.namespace}",
            self.release_name,
        ):
            _add_cluster_role(candidate_name, required=False)

        crbs = self._kubectl_json("get", "clusterrolebindings.rbac.authorization.k8s.io")
        if crbs is None and self.host_class != HostClass.NAMESPACE_SLOT:
            return _fail(
                "U20",
                "U20_SYNCER_OVERPRIVILEGED_ACCESS",
                "failed to list ClusterRoleBindings while auditing syncer RBAC",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )
        for crb in (crbs or {}).get("items") or []:
            if not isinstance(crb, Mapping):
                continue
            if any(_subject_matches_syncer(subj) for subj in (crb.get("subjects") or [])):
                role_name = str((crb.get("roleRef") or {}).get("name", "")).strip()
                err_msg = _add_cluster_role(role_name, required=True)
                if err_msg:
                    return _fail(
                        "U20",
                        "U20_SYNCER_OVERPRIVILEGED_ACCESS",
                        err_msg,
                        elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                        stream_names=(self.stream_name,),
                    )

        # Also check host RoleBindings across namespaces: syncer must never hold bindings outside self.namespace.
        rbs = self._kubectl_json("get", "rolebindings.rbac.authorization.k8s.io", "--all-namespaces")
        for rb in (rbs or {}).get("items") or []:
            if not isinstance(rb, Mapping):
                continue
            rb_ns = str((rb.get("metadata") or {}).get("namespace", "")).strip()
            if rb_ns == self.namespace:
                continue
            if any(_subject_matches_syncer(subj) for subj in (rb.get("subjects") or [])):
                rb_name = str((rb.get("metadata") or {}).get("name", "")).strip()
                return _fail(
                    "U20",
                    "U20_SYNCER_OVERPRIVILEGED_ACCESS",
                    f"syncer ServiceAccount {syncer_sa} has forbidden cross-namespace RoleBinding {rb_ns}/{rb_name}",
                    elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                    stream_names=(self.stream_name,),
                )

        cr: dict[str, Any] = (
            {"kind": "ClusterRole", "metadata": {"name": ",".join(audited_role_names)}, "rules": merged_rules}
            if audited_role_names
            else {}
        )

        def _can_read(resource: str) -> bool | None:
            r = self._kubectl("auth", "can-i", "get", resource, "--all-namespaces", "--as", syncer_sa)
            lines = [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
            ans = lines[-1] if lines else ""
            if ans == "yes" and r.returncode == 0:
                return True
            if ans == "no":
                return False
            return None

        sc_ans = _can_read("storageclasses.storage.k8s.io")
        node_ans = _can_read("nodes")
        sec_ans = _can_read("secrets")
        if None in (sc_ans, node_ans, sec_ans):
            return _fail(
                "U20",
                "U20_SYNCER_OVERPRIVILEGED_ACCESS",
                f"kubectl auth can-i --as {syncer_sa} returned non-boolean/error result "
                f"(storageclasses={sc_ans!r}, nodes={node_ans!r}, secrets={sec_ans!r})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        sc_name = str((self.installation.get("storage") or {}).get("controlPlaneClass", ""))
        pvc_list = self._kubectl_json("get", "pvc", "-n", self.namespace) or {}
        # H1: Only accept a SYNCED virtual PVC (carrying vcluster.loft.sh/managed-by), never the CP's own data-* PVC.
        pvc_bound = any(
            isinstance(item, Mapping)
            and ((item.get("metadata") or {}).get("labels") or {}).get(VCLUSTER_MARKER_LABEL) == self.release_name
            and (item.get("spec") or {}).get("storageClassName") == sc_name
            and (item.get("status") or {}).get("phase") == "Bound"
            for item in (pvc_list.get("items") or [])
        )
        return evaluate_u20(
            U20Observation(
                cluster_role=cr,
                syncer_can_read_storageclasses=sc_ans is True,
                syncer_can_read_nodes=node_ans is True,
                syncer_can_read_secrets_clusterwide=sec_ans is True,
                pvc_storage_class_name=sc_name,
                pvc_bound=pvc_bound,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u22_live(self, *, valid_oidc_token: str = "") -> ProbeResult:
        """Verifies TLSRoute passthrough against virtual CA and authenticates OIDC bearer via SelfSubjectReview (M1)."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U22",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U22 requires cluster-level Gateway API TLSRoute controller and DNS entry domain outside the namespace-scoped slot",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        entry_domain = str((self.installation.get("entry") or {}).get("domain", ""))
        expected_host = f"{self.stream_name}.{entry_domain}"
        route_obj, route_err = self._kubectl_json_with_err(
            "get", "tlsroutes.gateway.networking.k8s.io", self.release_name, "-n", self.namespace
        )
        if route_obj is None and self.host_class == HostClass.SINGLE_NODE_K3S and _is_missing_crd_error(route_err):
            return _defer(
                "U22",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                f"U22 requires Gateway API TLSRoute CRD (tlsroutes.gateway.networking.k8s.io absent on this host: {route_err})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )
        route = route_obj or {}

        # Extract virtual cluster CA from vc-<name>-access Secret so passthrough TLS verifies cleanly.
        ca_pem: str | None = None
        acc_sec = self._kubectl_json("get", "secret", f"{self.release_name}-access", "-n", self.namespace)
        if acc_sec is not None:
            raw_b64 = (acc_sec.get("data") or {}).get("config")
            if isinstance(raw_b64, str) and raw_b64.strip():
                try:
                    kc = yaml.safe_load(base64.b64decode(raw_b64).decode("utf-8"))
                    ca_b64 = kc["clusters"][0]["cluster"]["certificate-authority-data"]
                    ca_pem = base64.b64decode(ca_b64).decode("utf-8")
                except Exception:  # noqa: BLE001
                    ca_pem = None

        ssr_url = f"https://{expected_host}/apis/authentication.k8s.io/v1/selfsubjectreviews"
        ssr_body = json.dumps({"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
        base_headers = {"Content-Type": "application/json", "Accept": "application/json"}

        valid_resp = self.http_requester(
            "POST",
            ssr_url,
            {**base_headers, "Authorization": f"Bearer {valid_oidc_token}"} if valid_oidc_token else base_headers,
            ssr_body,
            ca_pem,
        )
        invalid_resp = self.http_requester(
            "POST",
            ssr_url,
            {**base_headers, "Authorization": "Bearer invalid-probe-token"},
            ssr_body,
            ca_pem,
        )

        svc_san = f"{self.release_name}.{self.namespace}.svc"
        passthrough_ok = (
            valid_resp.status != 0
            and expected_host in valid_resp.peer_cert_sans
            and (
                svc_san in valid_resp.peer_cert_sans
                or "kubernetes" in valid_resp.peer_cert_sans
                or "kubernetes.default.svc" in valid_resp.peer_cert_sans
            )
        )
        oidc_authed = False
        if valid_oidc_token and valid_resp.status in (200, 201):
            try:
                ssr_json = json.loads(valid_resp.body)
                if isinstance(ssr_json, Mapping):
                    username = str(((ssr_json.get("status") or {}).get("userInfo") or {}).get("username", ""))
                    oidc_authed = bool(username) and username != "system:anonymous"
            except json.JSONDecodeError:
                oidc_authed = False

        return evaluate_u22(
            U22Observation(
                expected_hostname=expected_host,
                tlsroute_manifest=route,
                tls_passthrough_verified=passthrough_ok,
                oidc_bearer_token_accepted=oidc_authed,
                invalid_oidc_token_rejected=invalid_resp.status in (401, 403),
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u23_live(self) -> ProbeResult:
        """Verifies read-only csi.spiffe.io SVID on synced workloads only, layer-pod exclusion, and rule A8 CSI guard."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U23",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U23 requires cluster-level SPIRE CSI driver, ClusterSPIFFEID CRD, and ValidatingAdmissionPolicy A8 outside the namespace-scoped slot",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        trust_domain = str((self.installation.get("core") or {}).get("trustDomain", ""))
        expected_spiffe_id = f"spiffe://{trust_domain}/stream/{self.stream_name}" if trust_domain else ""

        csids, csid_err = self._kubectl_json_with_err("get", "clusterspiffeids.spire.spiffe.io")
        if csids is None and self.host_class == HostClass.SINGLE_NODE_K3S and _is_missing_crd_error(csid_err):
            return _defer(
                "U23",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                f"U23 requires SPIRE ClusterSPIFFEID CRD (clusterspiffeids.spire.spiffe.io absent on this host: {csid_err})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        # Fetch Stream namespace labels and audit ALL ClusterSPIFFEIDs whose namespaceSelector matches this namespace (H1).
        ns_obj = self._kubectl_json("get", "namespace", self.namespace) or {}
        ns_labels = {str(k): str(v) for k, v in ((ns_obj.get("metadata") or {}).get("labels") or {}).items()}
        ns_labels.setdefault("kubernetes.io/metadata.name", self.namespace)

        namespace_matching_csids: list[Mapping[str, Any]] = []
        for item in (csids or {}).get("items") or []:
            if not isinstance(item, Mapping):
                continue
            spec = item.get("spec")
            if not isinstance(spec, Mapping):
                continue
            if _selector_matches_labels(spec.get("namespaceSelector"), ns_labels):
                namespace_matching_csids.append(item)

        synced = self._find_synced_pods()
        workload_pod = synced[0] if synced else {}
        wl_pod_name = str((workload_pod.get("metadata") or {}).get("name", ""))
        wl_csi_driver = ""
        wl_csi_ro = False
        for vol in (workload_pod.get("spec") or {}).get("volumes") or []:
            if isinstance(vol, Mapping) and isinstance(vol.get("csi"), Mapping):
                wl_csi_driver = str(vol["csi"].get("driver", ""))
                wl_csi_ro = vol["csi"].get("readOnly") is True
                break

        # Require live SVID inspection from inside the workload pod (never fabricate from ClusterSPIFFEID template, H1).
        wl_svid_uri: str | None = None
        if wl_pod_name:
            ok_svid, svid_out = self._exec_probe(
                wl_pod_name,
                "cat /var/run/spiffe/svid.uri 2>/dev/null || "
                "(openssl x509 -in /var/run/spiffe/svid.pem -noout -ext subjectAltName 2>/dev/null | "
                "sed -n 's/.*URI:\\(spiffe:\\/\\/[^, ]*\\).*/\\1/p' | head -n1)",
            )
            if ok_svid is True:
                first_line = svid_out.splitlines()[0].strip() if svid_out.splitlines() else ""
                if first_line.startswith("spiffe://"):
                    wl_svid_uri = first_line
            if wl_svid_uri is None:
                # Minimal workload containers (e.g. Alpine/distroless with spiffe-helper) mount
                # /var/run/spiffe/svid.pem without bundling an in-container openssl binary; parse
                # the X.509 SAN URI locally on the probe runner via standard openssl x509 CLI.
                ok_pem, pem_out = self._exec_probe(wl_pod_name, "cat /var/run/spiffe/svid.pem")
                if ok_pem is True and "-----BEGIN CERTIFICATE-----" in pem_out:
                    wl_svid_uri = _extract_spiffe_uri_from_pem(pem_out)

        def _pod_matches_spiffe(pod: Mapping[str, Any] | None) -> bool:
            if not pod:
                return False
            for vol in (pod.get("spec") or {}).get("volumes") or []:
                if isinstance(vol, Mapping) and isinstance(vol.get("csi"), Mapping) and vol["csi"].get("driver") == "csi.spiffe.io":
                    return True
            labels = {str(k): str(v) for k, v in ((pod.get("metadata") or {}).get("labels") or {}).items()}
            for csid in namespace_matching_csids:
                csid_spec = csid.get("spec") or {}
                # Empty/omitted podSelector ({} or None) matches ALL pods in Kubernetes/SPIRE (H1).
                if _selector_matches_labels(csid_spec.get("podSelector"), labels):
                    return True
            return False

        cp_pod = self._kubectl_json("get", "pod", f"{self.release_name}-0", "-n", self.namespace)
        dns_pod = self._find_coredns_pod()
        # Match actual charts/boundary/templates/snapshots.yaml pod label app.kubernetes.io/name=control-plane-snapshot (H1).
        snap_pods = self._kubectl_json("get", "pods", "-n", self.namespace, "-l", "app.kubernetes.io/name=control-plane-snapshot") or {}
        snap_items = [p for p in (snap_pods.get("items") or []) if isinstance(p, Mapping)]

        cp_got_svid = _pod_matches_spiffe(cp_pod)
        dns_got_svid = _pod_matches_spiffe(dns_pod)
        snap_got_svid = any(_pod_matches_spiffe(p) for p in snap_items)

        # Live dry-run=server tests against host ValidatingAdmissionPolicy A8.
        other_csi_rejected = False
        writable_csi_rejected = False
        label_prefix = str(self.installation.get("labelPrefix", ""))
        pools = self.installation.get("pools") or {}
        wl_node_selector = (
            {f"{label_prefix}/pool": self.stream_name}
            if self.stream_pool == "own"
            else dict((pools.get("shared") or {}).get("nodeSelector") or {})
        )
        base_labels: dict[str, str] = {VCLUSTER_MARKER_LABEL: self.release_name}
        if self.stream_uses_kernel and label_prefix:
            base_labels[f"{label_prefix}/task"] = "u23-csi-probe"

        def _dry_run_a8_pod(pod_name: str, driver: str, read_only: bool) -> bool:
            pod_spec: dict[str, Any] = {
                "restartPolicy": "Never",
                "terminationGracePeriodSeconds": 30,
                "priorityClassName": "workspace-workload",
                "securityContext": {"runAsNonRoot": True, "runAsUser": DEFAULT_U3_PROBE_UID, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [
                    {
                        "name": "probe",
                        "image": "registry.example.invalid/pause:3.10",
                        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                    }
                ],
                "volumes": [{"name": "csi-probe", "csi": {"driver": driver, "readOnly": read_only}}],
            }
            if wl_node_selector:
                pod_spec["nodeSelector"] = wl_node_selector
            if self.stream_runtime == "sandboxed":
                sandboxed_rc = str((self.installation.get("runtimes") or {}).get("sandboxed", ""))
                if sandboxed_rc:
                    pod_spec["runtimeClassName"] = sandboxed_rc
            pod_manifest = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": pod_name, "namespace": self.namespace, "labels": base_labels},
                "spec": pod_spec,
            }
            with tempfile.TemporaryDirectory(prefix="ws2b-u23-") as tmpdir:
                pf = Path(tmpdir) / f"{pod_name}.yaml"
                pf.write_text(yaml.safe_dump(pod_manifest, sort_keys=False), encoding="utf-8")
                res = self._kubectl("create", "--dry-run=server", "-f", str(pf))
                combined = (res.stdout + "\n" + res.stderr).lower()
                # Require exact policy name match (never match arbitrary "a8" substrings, H1).
                return res.returncode != 0 and "workspace-admission-a8-pod-security-csi" in combined

        other_csi_rejected = _dry_run_a8_pod("u23-other-csi", "ebs.csi.aws.com", True)
        writable_csi_rejected = _dry_run_a8_pod("u23-writable-spiffe", "csi.spiffe.io", False)

        return evaluate_u23(
            U23Observation(
                expected_spiffe_id=expected_spiffe_id,
                workload_csi_driver=wl_csi_driver,
                workload_csi_read_only=wl_csi_ro,
                workload_svid_uri=wl_svid_uri,
                control_plane_received_svid=cp_got_svid,
                coredns_received_svid=dns_got_svid,
                snapshot_job_received_svid=snap_got_svid,
                other_csi_driver_rejected_by_a8=other_csi_rejected,
                writable_spiffe_csi_rejected_by_a8=writable_csi_rejected,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def probe_u24_live(self, *, commit_sha: str = "") -> ProbeResult:
        """Verifies controller SA & kernel K6 OIDC -> Git API auth without static PAT (requires explicit probe commit_sha)."""
        start_ns = time.monotonic_ns()
        if self.host_class == HostClass.NAMESPACE_SLOT:
            return _defer(
                "U24",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                "U24 requires standing controller ServiceAccount, identity OIDC exchange, and Git provider API outside the namespace-scoped slot",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        git_cfg = self.installation.get("git") or {}
        ctrl_cfg = self.installation.get("controller") or {}
        id_cfg = self.installation.get("identity") or {}
        core_cfg = self.installation.get("core")
        api_url = str(git_cfg.get("apiUrl", "")).rstrip("/")
        decl_repo = str(git_cfg.get("declarationRepo", ""))
        status_ctx = str(git_cfg.get("statusContext", "workspace"))
        ctrl_ns = str(ctrl_cfg.get("namespace", ""))
        ctrl_sa = str(ctrl_cfg.get("serviceAccount", ""))
        ctrl_client_id = str(ctrl_cfg.get("identityClientId", ""))
        raw_issuer_url = str(id_cfg.get("issuer", ""))
        issuer_url = raw_issuer_url.rstrip("/")
        sel = ctrl_cfg.get("podSelector") or {}
        sel_expr = ",".join(f"{k}={v}" for k, v in sel.items())

        # Probe named ServiceAccount first (returns 404/Forbidden when controller is absent, unlike empty pod list, H4).
        sa_obj, sa_err = self._kubectl_json_with_err("get", "serviceaccount", ctrl_sa, "-n", ctrl_ns)
        if sa_obj is None and self.host_class == HostClass.SINGLE_NODE_K3S and (
            _is_forbidden_error(sa_err) or "not found" in sa_err.lower()
        ):
            return _defer(
                "U24",
                HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST,
                f"U24 controller ServiceAccount {ctrl_ns}/{ctrl_sa} not deployed on this host ({sa_err})",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        ctrl_pods = self._kubectl_json("get", "pods", "-n", ctrl_ns, "-l", sel_expr) if sel_expr else None
        ctrl_items = [p for p in ((ctrl_pods or {}).get("items") or []) if isinstance(p, Mapping)]
        if not ctrl_items:
            return _fail(
                "U24",
                "U24_OIDC_EXCHANGE_FAILED",
                f"no controller pods found in {ctrl_ns!r} matching {sel_expr!r} to verify absence of static PAT",
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_names=(self.stream_name,),
            )

        kern_cfg = core_cfg.get("kernel") if isinstance(core_cfg, Mapping) and isinstance(core_cfg.get("kernel"), Mapping) else None
        kern_ns = ""
        kern_items: list[Mapping[str, Any]] = []
        if kern_cfg is not None:
            kern_svc = str(kern_cfg.get("service", ""))
            kern_sel = kern_cfg.get("podSelector") or {}
            kern_sel_expr = ",".join(f"{k}={v}" for k, v in kern_sel.items())
            if "/" in kern_svc and kern_sel_expr:
                kern_ns = kern_svc.split("/", 1)[0]
                kern_pods = self._kubectl_json("get", "pods", "-n", kern_ns, "-l", kern_sel_expr) or {}
                kern_items = [p for p in (kern_pods.get("items") or []) if isinstance(p, Mapping)]

        pat_phrases = (
            "STATIC_PAT",
            "GIT_PAT",
            "PERSONAL_ACCESS_TOKEN",
            "FORGEJO_PAT",
            "GITEA_PAT",
            "PAT_TOKEN",
            "GIT_TOKEN_FILE",
            "GIT_API_TOKEN",
            "FORGE_TOKEN",
        )
        oidc_scope_re = re.compile(r"^[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*$")

        def _matches_pat_token(raw_name: Any) -> bool:
            norm = re.sub(r"[^A-Z0-9]+", "_", str(raw_name or "").upper()).strip("_")
            if not norm:
                return False
            padded = f"_{norm}_"
            return any(f"_{tok}_" in padded for tok in pat_phrases)

        def _pod_has_static_pat(pod: Mapping[str, Any]) -> bool:
            spec = _extract_pod_spec(pod)
            for _, container in _collect_pod_containers(spec):
                for env in container.get("env") or []:
                    if isinstance(env, Mapping) and _matches_pat_token(env.get("name")):
                        return True
                for ef in container.get("envFrom") or []:
                    if isinstance(ef, Mapping):
                        for ref_key in ("secretRef", "configMapRef"):
                            ref = ef.get(ref_key)
                            if isinstance(ref, Mapping) and _matches_pat_token(ref.get("name")):
                                return True
                for vm in container.get("volumeMounts") or []:
                    if isinstance(vm, Mapping):
                        mp = str(vm.get("mountPath") or "").rstrip("/")
                        if mp == "/var/run/nexus/forge-token" or mp.startswith("/var/run/nexus/forge-token/"):
                            return True
                        if _matches_pat_token(vm.get("name")):
                            return True
            for vol in spec.get("volumes") or []:
                if isinstance(vol, Mapping):
                    if _matches_pat_token(vol.get("name")):
                        return True
                    if isinstance(vol.get("secret"), Mapping) and _matches_pat_token(
                        vol["secret"].get("secretName")
                    ):
                        return True
                    proj = vol.get("projected")
                    if isinstance(proj, Mapping):
                        for src in proj.get("sources") or []:
                            if (
                                isinstance(src, Mapping)
                                and isinstance(src.get("secret"), Mapping)
                                and _matches_pat_token(src["secret"].get("name"))
                            ):
                                return True
            return False

        def _pod_has_valid_forge_oidc_volume(pod: Mapping[str, Any], expected_audience: str) -> bool:
            if not expected_audience:
                return False
            spec = _extract_pod_spec(pod)
            if spec.get("automountServiceAccountToken") is True:
                return False
            vol_ok = False
            edge_roots_vol_ok = False
            for vol in spec.get("volumes") or []:
                if not isinstance(vol, Mapping):
                    continue
                vname = str(vol.get("name") or "")
                if vname.startswith("kube-api-access-"):
                    return False
                if vname == "edge-roots":
                    cm = vol.get("configMap")
                    if isinstance(cm, Mapping) and str(cm.get("name") or "").strip():
                        edge_roots_vol_ok = True
                    continue
                if vname != "forge-oidc":
                    continue
                proj = vol.get("projected")
                if not isinstance(proj, Mapping):
                    continue
                for src in proj.get("sources") or []:
                    if not isinstance(src, Mapping):
                        continue
                    sat = src.get("serviceAccountToken")
                    if not isinstance(sat, Mapping):
                        continue
                    exp = sat.get("expirationSeconds")
                    exp_ok = isinstance(exp, int) and not isinstance(exp, bool) and 1 <= exp <= 600
                    if (
                        sat.get("path") == "token"
                        and sat.get("audience") == expected_audience
                        and exp_ok
                    ):
                        vol_ok = True
                        break
            if not (vol_ok and edge_roots_vol_ok):
                return False

            node_has_oidc_mount = False
            node_has_edge_roots_mount = False
            for group, container in _collect_pod_containers(spec):
                is_node = group == "containers.node"
                for vm in container.get("volumeMounts") or []:
                    if not isinstance(vm, Mapping):
                        continue
                    vm_name = vm.get("name")
                    if vm_name == "forge-oidc":
                        if not is_node:
                            return False
                        if (
                            vm.get("mountPath") == "/var/run/nexus/forge-oidc"
                            and vm.get("readOnly") is True
                        ):
                            node_has_oidc_mount = True
                        else:
                            return False
                    elif (
                        is_node
                        and vm_name == "edge-roots"
                        and vm.get("mountPath") == "/etc/nexus/edge-roots"
                        and vm.get("readOnly") is True
                    ):
                        node_has_edge_roots_mount = True
            return node_has_oidc_mount and node_has_edge_roots_mount

        def _read_kernel_input_oidc(
            pod: Mapping[str, Any], expected_token_endpoint: str
        ) -> tuple[bool, bool, str, str, str]:
            """Inspects mandatory `input` ConfigMap (single or #249 projected multi-part) on a kernel pod.

            Returns `(ok, static_token_found, client_id, scope, token_endpoint)`.
            Missing or unreadable `input` volumes fail closed (`ok == False`).
            """
            if not expected_token_endpoint or not kern_ns:
                return False, False, "", "", ""
            spec = _extract_pod_spec(pod)
            single_cm = ""
            projected_cms: list[str] = []
            for vol in spec.get("volumes") or []:
                if not isinstance(vol, Mapping) or vol.get("name") != "input":
                    continue
                cm = vol.get("configMap")
                if isinstance(cm, Mapping) and cm.get("name"):
                    single_cm = str(cm.get("name")).strip()
                    break
                proj = vol.get("projected")
                if isinstance(proj, Mapping):
                    for src in proj.get("sources") or []:
                        if isinstance(src, Mapping) and isinstance(src.get("configMap"), Mapping):
                            cname = str(src["configMap"].get("name") or "").strip()
                            if cname:
                                projected_cms.append(cname)
                    if projected_cms:
                        break
            if not single_cm and not projected_cms:
                return False, False, "", "", ""

            raw_input: str | None = None
            if single_cm:
                cm_obj = self._kubectl_json("get", "configmap", single_cm, "-n", kern_ns)
                if not isinstance(cm_obj, Mapping):
                    return False, False, "", "", ""
                val = (cm_obj.get("data") or {}).get("input.json")
                if isinstance(val, str) and val.strip():
                    raw_input = val
            else:
                manifest_obj = self._kubectl_json("get", "configmap", projected_cms[0], "-n", kern_ns)
                if not isinstance(manifest_obj, Mapping):
                    return False, False, "", "", ""
                raw_manifest = (manifest_obj.get("data") or {}).get("manifest.json")
                if not isinstance(raw_manifest, str):
                    return False, False, "", "", ""
                try:
                    manifest = json.loads(raw_manifest)
                except json.JSONDecodeError:
                    return False, False, "", "", ""
                if not isinstance(manifest, Mapping):
                    return False, False, "", "", ""
                parts_count = manifest.get("parts")
                expected_digest = str(manifest.get("digest") or "")
                if (
                    not isinstance(parts_count, int)
                    or isinstance(parts_count, bool)
                    or parts_count <= 0
                    or len(projected_cms) != parts_count + 1
                ):
                    return False, False, "", "", ""
                buf = bytearray()
                for idx in range(parts_count):
                    part_cm = self._kubectl_json("get", "configmap", projected_cms[idx + 1], "-n", kern_ns)
                    if not isinstance(part_cm, Mapping):
                        return False, False, "", "", ""
                    b64_chunk = (part_cm.get("binaryData") or {}).get(f"part-{idx:04d}")
                    if not isinstance(b64_chunk, str):
                        return False, False, "", "", ""
                    try:
                        buf.extend(base64.b64decode(b64_chunk, validate=True))
                    except Exception:
                        return False, False, "", "", ""
                actual_digest = "sha256:" + hashlib.sha256(bytes(buf)).hexdigest()
                if expected_digest != actual_digest:
                    return False, False, "", "", ""
                try:
                    raw_input = bytes(buf).decode("utf-8")
                except UnicodeDecodeError:
                    return False, False, "", "", ""

            if not raw_input or not raw_input.strip():
                return False, False, "", "", ""
            try:
                parsed = json.loads(raw_input)
            except json.JSONDecodeError:
                return False, False, "", "", ""
            if not isinstance(parsed, Mapping):
                return False, False, "", "", ""
            forge = parsed.get("forge")
            if not isinstance(forge, Mapping):
                return False, False, "", "", ""
            if "token" in forge and forge.get("token"):
                return False, True, "", "", ""
            oidc = forge.get("oidc")
            if not isinstance(oidc, Mapping):
                return False, False, "", "", ""
            if oidc.get("assertion_file") != "/var/run/nexus/forge-oidc/token":
                return False, False, "", "", ""
            if oidc.get("bundle") != "/etc/nexus/edge-roots/ca.pem":
                return False, False, "", "", ""
            token_ep = oidc.get("token_endpoint")
            if not isinstance(token_ep, str) or token_ep != expected_token_endpoint:
                return False, False, "", "", ""
            cid_raw = oidc.get("client_id")
            if not isinstance(cid_raw, str):
                return False, False, "", "", ""
            cid = cid_raw.strip()
            if not cid or cid != cid_raw or any(ch.isspace() for ch in cid):
                return False, False, "", "", ""
            sc = oidc.get("scope", "")
            if sc is None:
                sc = ""
            if not _is_valid_git_oidc_scope(sc):
                return False, False, "", "", ""
            return True, False, cid, str(sc), token_ep

        def _select_controller_container(spec: Mapping[str, Any]) -> Mapping[str, Any] | None:
            containers = [c for c in (spec.get("containers") or []) if isinstance(c, Mapping)]
            for container in containers:
                if container.get("name") == "workspace-controller":
                    return container
            if len(containers) == 1:
                return containers[0]
            return None

        def _pod_controller_raw_env(pod: Mapping[str, Any], env_name: str) -> tuple[bool, Any]:
            container = _select_controller_container(_extract_pod_spec(pod))
            if container is None:
                return False, None
            for env in container.get("env") or []:
                if isinstance(env, Mapping) and env.get("name") == env_name:
                    return True, env.get("value")
            return False, None

        def _is_valid_git_oidc_scope(raw_val: Any) -> bool:
            if not isinstance(raw_val, str):
                return False
            if raw_val == "":
                return True
            tokens = raw_val.split(" ")
            return (
                len(raw_val) <= 256
                and oidc_scope_re.fullmatch(raw_val) is not None
                and not any(
                    tok.lower().startswith(("kc-admin-api", "realm-management"))
                    for tok in tokens
                )
            )

        def _is_least_privilege_git_token(token: str) -> bool:
            parts = token.split(".")
            if len(parts) != 3:
                return True
            payload_b64 = parts[1]
            if not payload_b64 or "=" in payload_b64:
                return False
            pad = "=" * ((4 - (len(payload_b64) % 4)) % 4)
            try:
                claims = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8"))
            except Exception:
                return False
            if not isinstance(claims, Mapping):
                return False
            scope_claim = claims.get("scope")
            if scope_claim is not None:
                if not isinstance(scope_claim, str):
                    return False
                if any(
                    tok.lower().startswith(("kc-admin-api", "realm-management"))
                    for tok in scope_claim.split()
                ):
                    return False
            resource_access = claims.get("resource_access")
            if resource_access is not None:
                if not isinstance(resource_access, Mapping):
                    return False
                if any(str(k).lower().startswith("realm-management") for k in resource_access):
                    return False
            return True

        used_static_pat = any(_pod_has_static_pat(p) for p in (*ctrl_items, *kern_items))
        ctrl_oidc_scope = ""
        ctrl_oidc_scope_valid = True
        for p in ctrl_items:
            found_scope, raw_scope = _pod_controller_raw_env(p, "WORKSPACE_CONTROLLER_OIDC_SCOPE")
            if found_scope:
                if not _is_valid_git_oidc_scope(raw_scope):
                    ctrl_oidc_scope_valid = False
                    break
                if raw_scope:
                    ctrl_oidc_scope = raw_scope
                    break

        def _exchange_sa_oidc(
            sa: str,
            ns: str,
            client_id: str,
            scope: str = "",
            *,
            token_endpoint: str = "",
        ) -> str:
            if not (sa and ns and client_id and issuer_url):
                return ""
            eff_endpoint = token_endpoint or f"{issuer_url}/protocol/openid-connect/token"
            tok_res = self._kubectl("create", "token", sa, "-n", ns, "--audience", issuer_url)
            sa_jwt = tok_res.stdout.strip() if tok_res.returncode == 0 else ""
            if not sa_jwt:
                return ""
            form_params: dict[str, str] = {
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": sa_jwt,
            }
            if scope:
                form_params["scope"] = scope
            ex_body = urlencode(form_params)
            ex_resp = self.http_requester(
                "POST",
                eff_endpoint,
                {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                ex_body,
                None,
            )
            if ex_resp.status != 200:
                return ""
            try:
                ex_json = json.loads(ex_resp.body)
                if isinstance(ex_json, Mapping):
                    tok = str(ex_json.get("access_token", "")).strip()
                    if tok and not _is_least_privilege_git_token(tok):
                        return ""
                    return tok
            except json.JSONDecodeError:
                return ""
            return ""

        ctrl_access_token = (
            _exchange_sa_oidc(ctrl_sa, ctrl_ns, ctrl_client_id, scope=ctrl_oidc_scope)
            if ctrl_oidc_scope_valid
            else ""
        )
        oidc_token_ok = bool(ctrl_access_token)

        owner, repo = _parse_repo_owner_name(decl_repo)
        ctrl_headers = {
            "Authorization": f"Bearer {ctrl_access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        # Never mutate default_branch HEAD automatically: require an explicit probe commit_sha (H4).
        target_sha = commit_sha.strip()
        check_posted = False
        gate_posted = False
        readback_contexts: list[str] = []

        if oidc_token_ok and api_url and owner and repo and target_sha:
            for ctx_suffix in ("check", "gate"):
                ctx_name = f"{status_ctx}/{ctx_suffix}"
                post_resp = self.http_requester(
                    "POST",
                    f"{api_url}/repos/{owner}/{repo}/statuses/{target_sha}",
                    ctrl_headers,
                    json.dumps({"state": "success", "context": ctx_name, "description": "WS2b live U24 probe"}),
                    None,
                )
                if ctx_suffix == "check":
                    check_posted = post_resp.status in (200, 201)
                else:
                    gate_posted = post_resp.status in (200, 201)

            rb_resp = self.http_requester(
                "GET", f"{api_url}/repos/{owner}/{repo}/commits/{target_sha}/statuses", ctrl_headers, None, None
            )
            if rb_resp.status == 200:
                try:
                    items = json.loads(rb_resp.body)
                    if isinstance(items, list):
                        readback_contexts = [
                            str(item.get("context", ""))
                            for item in items
                            if isinstance(item, Mapping) and item.get("context")
                        ]
                except json.JSONDecodeError:
                    readback_contexts = []

        # Verify kernel K6 Git API read with a SEPARATE OIDC exchange using the kernel pod's
        # dedicated non-default ServiceAccount, projected `forge-oidc` token volume, `edge-roots`
        # mount, and mandatory `input` ConfigMap `forge.oidc` block (`#162`, H4).
        # shortcut: exchanges a fresh `kubectl create token --audience <issuer>` SA token from
        # outside the pod rather than reading `/var/run/nexus/forge-oidc/token` from inside the
        # running kernel container; pod-spec projection (`audience`, `expirationSeconds <= 600`,
        # `path: token`, `node`-only readOnly mount) is verified statically above.
        k6_read_ok = False
        if api_url and owner and repo:
            if kern_cfg is not None:
                if kern_items and raw_issuer_url and issuer_url:
                    expected_kern_ep = f"{issuer_url}/protocol/openid-connect/token"
                    kern_sa = str((kern_items[0].get("spec") or {}).get("serviceAccountName", "")).strip()
                    all_kern_pods_ok = bool(kern_sa) and kern_sa != "default" and all(
                        str((kp.get("spec") or {}).get("serviceAccountName", "")).strip() == kern_sa
                        and _pod_has_valid_forge_oidc_volume(kp, raw_issuer_url)
                        for kp in kern_items
                    )
                    kern_client_id = ""
                    kern_oidc_scope = ""
                    kern_token_endpoint = ""

                    # Always inspect every kernel pod's `input` ConfigMap even if volume checks
                    # failed so a static `forge.token` entry is still reported as U24_STATIC_PAT_USED.
                    cm_seen = False
                    for kp in kern_items:
                        cm_ok, cm_static_tok, cm_client_id, cm_scope, cm_ep = _read_kernel_input_oidc(
                            kp, expected_kern_ep
                        )
                        if cm_static_tok:
                            used_static_pat = True
                            all_kern_pods_ok = False
                            break
                        if not cm_ok:
                            all_kern_pods_ok = False
                            continue
                        if not cm_seen:
                            kern_client_id = cm_client_id
                            kern_oidc_scope = cm_scope
                            kern_token_endpoint = cm_ep
                            cm_seen = True
                        elif (cm_client_id, cm_scope, cm_ep) != (
                            kern_client_id,
                            kern_oidc_scope,
                            kern_token_endpoint,
                        ):
                            all_kern_pods_ok = False
                    if not cm_seen:
                        all_kern_pods_ok = False

                    if all_kern_pods_ok:
                        kern_access_token = _exchange_sa_oidc(
                            kern_sa,
                            kern_ns,
                            kern_client_id,
                            scope=kern_oidc_scope,
                            token_endpoint=kern_token_endpoint,
                        )
                        if kern_access_token:
                            k6_headers = {
                                "Authorization": f"Bearer {kern_access_token}",
                                "Accept": "application/json",
                            }
                            k6_resp = self.http_requester(
                                "GET", f"{api_url}/repos/{owner}/{repo}", k6_headers, None, None
                            )
                            k6_read_ok = k6_resp.status == 200
            elif oidc_token_ok and not self.stream_uses_kernel:
                repo_resp = self.http_requester("GET", f"{api_url}/repos/{owner}/{repo}", ctrl_headers, None, None)
                k6_read_ok = repo_resp.status == 200

        return evaluate_u24(
            U24Observation(
                status_context_prefix=status_ctx,
                used_static_pat=used_static_pat,
                oidc_token_exchange_ok=oidc_token_ok,
                check_status_posted=check_posted,
                gate_status_posted=gate_posted,
                readback_contexts=tuple(readback_contexts),
                kernel_k6_oidc_read_ok=k6_read_ok,
                elapsed_ms=int((time.monotonic_ns() - start_ns) // 1_000_000),
                stream_name=self.stream_name,
            )
        )

    def execute_live(
        self,
        *,
        selected_facts: Sequence[str] | None = None,
        include_u21: bool = True,
        valid_oidc_token: str = "",
        u24_commit_sha: str = "",
    ) -> list[ProbeResult]:
        """Executes real live collectors for every early-probe fact (U1-U11, U19-U20, U22-U24, plus optional U21)."""
        fact_filter = set(selected_facts) if selected_facts is not None else None
        live_handlers: dict[str, Callable[[], ProbeResult]] = {
            "U1": self.probe_u1_live,
            "U2": self.probe_u2_live,
            "U3": self.probe_u3_live,
            "U4": self.probe_u4_live,
            "U5": self.probe_u5_live,
            "U6": self.probe_u6_live,
            "U7": self.probe_u7_live,
            "U8": self.probe_u8_live,
            "U9": self.probe_u9_live,
            "U10": self.probe_u10_live,
            "U11": self.probe_u11_live,
            "U19": self.probe_u19_live,
            "U20": self.probe_u20_live,
            "U22": lambda: self.probe_u22_live(valid_oidc_token=valid_oidc_token),
            "U23": self.probe_u23_live,
            "U24": lambda: self.probe_u24_live(commit_sha=u24_commit_sha),
        }
        results: list[ProbeResult] = []
        for spec in EARLY_PROBE_SPECS:
            fid = spec.fact_id
            if fact_filter is not None and fid not in fact_filter:
                continue
            if fid == "U21":
                if include_u21:
                    results.append(
                        run_u21_optional_hook(
                            profile=ProbeProfile.DEV_HOST,
                            dry_run=False,
                            context={
                                "installation": dict(self.installation),
                                "stream_name": self.stream_name,
                                "namespace": self.namespace,
                                "host_class": self.host_class.value,
                            },
                        )
                    )
                continue
            handler = live_handlers[fid]
            try:
                results.append(handler())
            except Exception as exc:  # noqa: BLE001
                results.append(
                    _fail(
                        fid,
                        spec.failure_codes[0],
                        f"live collector {fid} raised unexpected {type(exc).__name__}: {exc}",
                        elapsed_ms=0,
                        stream_names=(self.stream_name,),
                    )
                )
        return results


def evaluate_observations_mapping(
    observations: Mapping[str, Any],
    *,
    selected_facts: Sequence[str] | None = None,
    include_u21: bool = True,
    ring_defaults: Mapping[str, Any] | None = None,
    provenance_tag: str | None = None,
) -> list[ProbeResult]:
    """Evaluates a structured mapping of U* observation objects/dicts; missing facts FAIL closed (B1, H4)."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    fact_filter = set(selected_facts) if selected_facts is not None else None

    if provenance_tag is None:
        digest = hashlib.sha256(json.dumps(sorted(observations.keys())).encode("utf-8")).hexdigest()[:12]
        provenance_tag = f"observations sha256={digest}"

    dispatch: dict[str, tuple[type[Any], Callable[[Any], ProbeResult]]] = {
        "U1": (U1Observation, lambda o: evaluate_u1(o, ring_defaults=defaults)),
        "U2": (U2Observation, evaluate_u2),
        "U3": (U3Observation, evaluate_u3),
        "U4": (U4Observation, evaluate_u4),
        "U5": (U5Observation, evaluate_u5),
        "U6": (U6Observation, evaluate_u6),
        "U7": (U7Observation, evaluate_u7),
        "U8": (U8Observation, evaluate_u8),
        "U9": (U9Observation, evaluate_u9),
        "U10": (U10Observation, evaluate_u10),
        "U11": (U11Observation, evaluate_u11),
        "U19": (U19Observation, evaluate_u19),
        "U20": (U20Observation, evaluate_u20),
        "U22": (U22Observation, evaluate_u22),
        "U23": (U23Observation, evaluate_u23),
        "U24": (U24Observation, evaluate_u24),
    }

    results: list[ProbeResult] = []
    for spec in EARLY_PROBE_SPECS:
        fid = spec.fact_id
        if fact_filter is not None and fid not in fact_filter:
            continue
        if fid == "U21":
            if include_u21:
                # H4: Always pass dry_run=True during offline observation evaluation so WS2c never hits a live gateway.
                results.append(
                    run_u21_optional_hook(
                        profile=ProbeProfile.DEV_HOST,
                        dry_run=True,
                        context=observations.get("U21") if isinstance(observations.get("U21"), Mapping) else None,
                    )
                )
            continue

        obs_raw = observations.get(fid)
        if obs_raw is None:
            # B1: Missing facts in a non-dry observations run FAIL closed.
            results.append(
                _fail(
                    fid,
                    f"{fid}_NOT_MEASURED",
                    f"[{provenance_tag}] no observation recorded for {fid} ({spec.title})",
                    elapsed_ms=0,
                    stream_names=(),
                )
            )
            continue

        obs_cls, evaluator = dispatch[fid]
        start_ns = time.monotonic_ns()
        if isinstance(obs_raw, obs_cls):
            res = evaluator(obs_raw)
        elif isinstance(obs_raw, Mapping):
            try:
                res = evaluator(obs_cls(**obs_raw))
            except TypeError as exc:
                raise ValueError(f"invalid observation fields for {fid}: {exc}") from exc
        else:
            raise ValueError(f"observation for {fid} must be {obs_cls.__name__} or Mapping, got {type(obs_raw).__name__}")
        eval_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        results.append(
            ProbeResult(
                fact_id=res.fact_id,
                status=res.status,
                elapsed_ms=res.elapsed_ms if res.elapsed_ms > 0 else eval_ms,
                stream_names=res.stream_names,
                failure_code=res.failure_code,
                detail=f"[{provenance_tag}] {res.detail}",
            )
        )

    return results


def build_dry_run_results(
    *,
    profile: ProbeProfile,
    selected_facts: Sequence[str] | None = None,
    include_u21: bool = True,
    ring_defaults: Mapping[str, Any] | None = None,
    runner: CommandRunner = default_command_runner,
) -> list[ProbeResult]:
    """Produces deterministic offline dry-run entries after verifying real charts/vcluster-values OSS compliance."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    fact_filter = set(selected_facts) if selected_facts is not None else None
    results: list[ProbeResult] = []

    # Verify real charts/vcluster-values output when helm is available, else validate default values structure.
    oss_violations: list[tuple[str, str]]
    try:
        raw_vals, _ = render_sandbox_vcluster_values(
            stream_name="dryrun",
            namespace="sandbox-dryrun",
            lifecycle="active",
            ring_defaults=defaults,
            runner=runner,
        )
        oss_violations = check_oss_compliance(raw_vals, defaults)
    except RuntimeError:
        oss_violations = check_oss_compliance(defaults.get("vclusterValuesDefaults") or {}, defaults)

    for spec in EARLY_PROBE_SPECS:
        fid = spec.fact_id
        if fact_filter is not None and fid not in fact_filter:
            continue
        if fid == "U21":
            if include_u21:
                results.append(run_u21_optional_hook(profile=profile, dry_run=True))
            continue
        if fid == "U1" and oss_violations:
            code, msg = oss_violations[0]
            results.append(_fail("U1", code, f"dry-run OSS compliance check failed: {msg}", elapsed_ms=0, stream_names=()))
            continue
        if profile == ProbeProfile.NAMESPACE_SANDBOX and spec.scope == ProbeScope.DEV_HOST:
            results.append(
                ProbeResult(
                    fact_id=fid,
                    status="SKIPPED",
                    elapsed_ms=0,
                    stream_names=(),
                    detail=f"dry-run namespace-sandbox scope: {spec.skip_reason_sandbox}",
                )
            )
        else:
            results.append(
                ProbeResult(
                    fact_id=fid,
                    status="NOT_RUN",
                    elapsed_ms=0,
                    stream_names=(),
                    detail=f"dry-run planned ({spec.scope.value}): {spec.title}",
                )
            )

    return results


__all__ = [
    "ARGOCD_CASCADING_FINALIZER",
    "BOUNDARY_CHART_DIR",
    "CommandResult",
    "CommandRunner",
    "DevHostExecutor",
    "EARLY_PROBE_SPECS",
    "EARLY_PROBE_SPEC_BY_ID",
    "FORBIDDEN_SANDBOX_NAMESPACES",
    "HostClass",
    "HostRequirement",
    "HttpRequester",
    "HttpResponse",
    "KubeconfigHttpsGetter",
    "NamespaceSandboxExecutor",
    "PRIVATE_JWK_FIELDS",
    "PortForwardFactory",
    "ProbeProfile",
    "ProbeResult",
    "ProbeScope",
    "ProbeSpec",
    "RING_DEFAULTS_PATH",
    "SANDBOX_FEASIBLE_FACT_IDS",
    "VALID_HOST_REQUIREMENTS",
    "U1Observation",
    "U2Observation",
    "U3Observation",
    "U4Observation",
    "U5Observation",
    "U6Observation",
    "U7Observation",
    "U8Observation",
    "U9Observation",
    "U10Observation",
    "U11Observation",
    "U19Observation",
    "U20Observation",
    "U22Observation",
    "U23Observation",
    "U24Observation",
    "VCLUSTER_MARKER_LABEL",
    "VCLUSTER_NAMESPACE_LABEL",
    "VCLUSTER_VALUES_CHART_DIR",
    "WS2B_OWNED_FACT_IDS",
    "audit_container_restricted_pss",
    "audit_pod_restricted_pss",
    "build_dry_run_results",
    "check_oss_compliance",
    "decode_jwt_claims",
    "default_command_runner",
    "default_http_requester",
    "evaluate_observations_mapping",
    "evaluate_u1",
    "evaluate_u2",
    "evaluate_u3",
    "evaluate_u4",
    "evaluate_u5",
    "evaluate_u6",
    "evaluate_u7",
    "evaluate_u8",
    "evaluate_u9",
    "evaluate_u10",
    "evaluate_u11",
    "evaluate_u19",
    "evaluate_u20",
    "evaluate_u22",
    "evaluate_u23",
    "evaluate_u24",
    "https_get_over_kubeconfig",
    "is_sandbox_object_owned_by_run",
    "load_ring_defaults",
    "parse_kubeconfig_server",
    "parse_semver",
    "render_sandbox_boundary_coredns",
    "render_sandbox_vcluster_values",
    "run_u21_optional_hook",
    "validate_sandbox_namespace",
]
