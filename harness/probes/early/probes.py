# Feature: WS2b
"""Automated early-probe definitions, evaluators, and live executors (SPEC.md §§13, 14.1)."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from enum import Enum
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
import uuid

import yaml

from harness.runner.report import EvidenceEntry
from harness.runner.teardown import ClusterResource, LeakedObject, TeardownAuditResult

REPO_ROOT = Path(__file__).resolve().parents[3]
RING_DEFAULTS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
BOUNDARY_COREDNS_TEMPLATE_PATH = REPO_ROOT / "charts" / "boundary" / "templates" / "coredns.yaml"

SEMVER_RE = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
STREAM_NAME_MAX_LEN = 35
K8S_NAME_MAX_LEN = 63

VCLUSTER_MARKER_LABEL = "vcluster.loft.sh/managed-by"
VCLUSTER_NAMESPACE_LABEL = "vcluster.loft.sh/namespace"
ARGOCD_CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"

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

# Logs indicating a commercial/licence-gated startup path in vCluster OSS (W32 / U1).
LICENCE_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"license\s+(?:required|invalid|expired|missing)", re.IGNORECASE),
    re.compile(r"pro\s+feature\s+.*(?:requires|disabled|enabled)", re.IGNORECASE),
    re.compile(r"vcluster\.pro\s+license", re.IGNORECASE),
    re.compile(r"trial\s+expired", re.IGNORECASE),
)

# Namespace-scoped resource kinds audited before/after sandbox runs for leak detection.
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
)


class ProbeScope(str, Enum):
    """Execution environment scope for an early-probe fact."""

    NAMESPACE_SANDBOX = "namespace-sandbox"
    DEV_HOST = "dev-host"


class ProbeProfile(str, Enum):
    """Target profile accepted by the early-probe CLI."""

    NAMESPACE_SANDBOX = "namespace-sandbox"
    DEV_HOST = "dev-host"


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
    peer_cert_issuer_cn: str = ""


CommandRunner = Callable[[Sequence[str], int], CommandResult]
HttpRequester = Callable[[str, str, Mapping[str, str], str | None], HttpResponse]


@dataclass(frozen=True)
class ProbeResult:
    """Structured empirical outcome for one early-probe fact."""

    fact_id: str
    status: str  # PASS | FAIL | SKIPPED | NOT_RUN
    elapsed_ms: int
    stream_names: tuple[str, ...] = ()
    failure_code: str | None = None
    detail: str = ""
    metrics: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in {"PASS", "FAIL", "SKIPPED", "NOT_RUN"}:
            raise ValueError(f"invalid probe status {self.status!r}")
        if self.elapsed_ms < 0:
            raise ValueError(f"elapsed_ms must be >= 0, got {self.elapsed_ms}")
        if self.status == "FAIL" and not self.failure_code:
            raise ValueError(f"FAIL result for {self.fact_id} must set failure_code")
        object.__setattr__(self, "metrics", dict(self.metrics))

    def to_evidence_entry(self) -> EvidenceEntry:
        prefix = f"[{self.failure_code}] " if self.failure_code else ""
        full_detail = f"{prefix}{self.detail}".strip()
        return EvidenceEntry(
            id=self.fact_id,
            status=self.status,
            elapsed_ms=int(self.elapsed_ms),
            stream_names=self.stream_names,
            detail=full_detail,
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


# ---------------------------------------------------------------------------
# Observation dataclasses for every WS2b early-probe fact
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class U1Observation:
    """Observed state for U1: vCluster OSS startup at pinned digests with zero licence/pro features."""

    vcluster_version: str
    values: Mapping[str, Any]
    control_plane_pod: Mapping[str, Any]
    ready: bool
    boot_elapsed_ms: int
    logs: str = ""
    expected_images: Mapping[str, str] = field(default_factory=dict)
    stream_name: str = "probe"


@dataclass(frozen=True)
class U2Observation:
    """Observed state for U2: replicas: 0 accepted cleanly; sleep and wake timing measured."""

    scale_down_accepted: bool
    sleeping_replicas_spec: int
    sleeping_ready_pods: int
    sleep_elapsed_ms: int
    scale_up_accepted: bool
    woken_ready_pods: int
    virtual_api_reachable_after_wake: bool
    wake_elapsed_ms: int
    pvc_preserved: bool = True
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
    read_signing_key_secret: bool = False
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
    used_static_client_secret: bool = False
    used_static_jwks: bool = True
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
    coredns_pod: Mapping[str, Any] | None = None
    rewrite_hosts_enabled: bool = False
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
    """Observed state for U20: minimal syncer ClusterRole & PVC binding against unreadable StorageClass."""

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
    """Observed state for U24: controller SA token -> OIDC -> Git commit status API without static PAT."""

    status_context_prefix: str
    used_static_pat: bool
    oidc_token_exchange_ok: bool
    check_status_posted: bool
    gate_status_posted: bool
    readback_contexts: Sequence[str]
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
        title="vCluster chart accepts replicas: 0; sleep and wake durations measured",
        scope=ProbeScope.NAMESPACE_SANDBOX,
        spec_section="SPEC.md §§4.4, 4.6, 14.1 (U2)",
        skip_reason_sandbox="",
        failure_codes=(
            "U2_SCALE_ZERO_REJECTED",
            "U2_SLEEP_PODS_REMAINING",
            "U2_PVC_LOST",
            "U2_WAKE_FAILED",
            "U2_WAKE_API_UNREACHABLE",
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
            "U7_COREDNS_PSS_VIOLATION",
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
        title="Syncer runs with exact minimal ClusterRole and PVCs bind against unreadable host StorageClass",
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
        title="Controller SA token -> OIDC -> Git commit status API works without static PAT",
        scope=ProbeScope.DEV_HOST,
        spec_section="SPEC.md §§7.2, 14.1 (U24)",
        skip_reason_sandbox="requires standing dev-host identity service and Git provider API with OIDC token acceptance",
        failure_codes=(
            "U24_STATIC_PAT_USED",
            "U24_OIDC_EXCHANGE_FAILED",
            "U24_STATUS_POST_FAILED",
            "U24_STATUS_READBACK_MISSING",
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


def _resolve_dotted_wildcard(node: Any, segments: Sequence[str], prefix: str = "") -> list[tuple[str, Any]]:
    """Resolves a dotted path supporting `*` wildcard segments against a nested mapping."""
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


def check_oss_compliance(
    values: Mapping[str, Any],
    ring_defaults: Mapping[str, Any] | None = None,
) -> list[tuple[str, str]]:
    """Checks vCluster Helm values against W32 ossCompliance rules in vcluster-ring-defaults.yaml.

    Returns a list of `(failure_code, message)` pairs; empty means compliant.
    """
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    oss = defaults.get("ossCompliance")
    if not isinstance(oss, Mapping):
        return [("U1_PRO_FEATURE_ENABLED", "vcluster-ring-defaults.yaml missing ossCompliance section")]

    violations: list[tuple[str, str]] = []

    required_values = oss.get("requiredValues", {})
    if isinstance(required_values, Mapping):
        for req_path, expected in required_values.items():
            present, actual = _get_dotted(values, str(req_path))
            if not present or actual is not expected:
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

    forbidden_keys = oss.get("forbiddenProKeys", [])
    if isinstance(forbidden_keys, list):
        for rule in forbidden_keys:
            if not isinstance(rule, Mapping):
                continue
            path_str = str(rule.get("path", ""))
            kind = str(rule.get("kind", "presence"))
            if not path_str:
                continue
            matches = _resolve_dotted_wildcard(values, path_str.split("."))
            for resolved_path, val in matches:
                if kind == "presence":
                    if val is not None:
                        violations.append(
                            ("U1_PRO_FEATURE_ENABLED", f"forbidden pro key {resolved_path!r} is present")
                        )
                elif kind == "bool_false_only":
                    if val is not False:
                        code = (
                            "U1_COREDNS_ENABLED"
                            if resolved_path == "controlPlane.coredns.embedded"
                            else "U1_PRO_FEATURE_ENABLED"
                        )
                        violations.append(
                            (code, f"forbidden pro boolean {resolved_path!r} must be false, got {val!r}")
                        )
                elif kind == "disabled_struct":
                    if val is None:
                        continue
                    if isinstance(val, Mapping):
                        enabled = val.get("enabled")
                        other_truthy = [
                            k for k, v in val.items() if k != "enabled" and v not in (None, False, "", [], {})
                        ]
                        if enabled is True or (enabled is not False and other_truthy):
                            violations.append(
                                (
                                    "U1_PRO_FEATURE_ENABLED",
                                    f"forbidden pro block {resolved_path!r} is enabled ({val!r})",
                                )
                            )
                    else:
                        violations.append(
                            (
                                "U1_PRO_FEATURE_ENABLED",
                                f"forbidden pro block {resolved_path!r} has non-disabled value {val!r}",
                            )
                        )
                elif kind == "empty_only":
                    if val not in (None, [], {}, ""):
                        violations.append(
                            (
                                "U1_PRO_FEATURE_ENABLED",
                                f"forbidden pro list/map {resolved_path!r} must be empty, got {val!r}",
                            )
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
) -> list[str]:
    """Audits a single container/initContainer against Kubernetes `restricted` PSS + A8 capability ban."""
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

    # Effective runAsNonRoot
    c_non_root = csec.get("runAsNonRoot")
    p_non_root = pod_sec.get("runAsNonRoot")
    eff_non_root = c_non_root if c_non_root is not None else p_non_root
    if eff_non_root is not True:
        violations.append(f"{label}.securityContext.runAsNonRoot={eff_non_root!r} (must be true)")

    # Effective runAsUser != 0
    c_uid = csec.get("runAsUser")
    p_uid = pod_sec.get("runAsUser")
    if c_uid == 0:
        violations.append(f"{label}.securityContext.runAsUser=0 (root UID forbidden)")
    elif c_uid is None and p_uid == 0:
        violations.append(f"pod.securityContext.runAsUser=0 inherited by {label}")

    # Effective seccompProfile
    c_seccomp = csec.get("seccompProfile")
    p_seccomp = pod_sec.get("seccompProfile")
    eff_seccomp = c_seccomp if isinstance(c_seccomp, Mapping) else p_seccomp
    seccomp_type = eff_seccomp.get("type") if isinstance(eff_seccomp, Mapping) else None
    if seccomp_type not in RESTRICTED_ALLOWED_SECCOMP_TYPES:
        violations.append(
            f"{label}.securityContext.seccompProfile.type={seccomp_type!r} "
            "(must be RuntimeDefault or Localhost)"
        )

    # Capabilities: must drop ALL and add nothing (A8 forbids NET_RAW and all added caps).
    caps = csec.get("capabilities")
    if not isinstance(caps, Mapping):
        violations.append(f"{label}.securityContext.capabilities.drop missing ALL")
    else:
        drop_list = caps.get("drop")
        dropped_upper = (
            {str(item).upper() for item in drop_list} if isinstance(drop_list, list) else set()
        )
        if "ALL" not in dropped_upper:
            violations.append(f"{label}.securityContext.capabilities.drop={drop_list!r} (must include ALL)")
        add_list = caps.get("add")
        if isinstance(add_list, list) and len(add_list) > 0:
            violations.append(
                f"{label}.securityContext.capabilities.add={add_list!r} (added capabilities forbidden)"
            )

    # Host ports forbidden
    ports = container.get("ports")
    if isinstance(ports, list):
        for p in ports:
            if isinstance(p, Mapping) and p.get("hostPort"):
                violations.append(f"{label}.ports.hostPort={p.get('hostPort')!r} (hostPort forbidden)")

    # procMount
    proc_mount = csec.get("procMount")
    if proc_mount not in (None, "Default"):
        violations.append(f"{label}.securityContext.procMount={proc_mount!r} (must be Default)")

    # SELinux
    selinux = csec.get("seLinuxOptions")
    if isinstance(selinux, Mapping):
        if selinux.get("type", "") not in RESTRICTED_ALLOWED_SELINUX_TYPES:
            violations.append(f"{label}.securityContext.seLinuxOptions.type={selinux.get('type')!r}")
        if selinux.get("user"):
            violations.append(f"{label}.securityContext.seLinuxOptions.user={selinux.get('user')!r}")
        if selinux.get("role"):
            violations.append(f"{label}.securityContext.seLinuxOptions.role={selinux.get('role')!r}")

    return violations


def audit_pod_restricted_pss(pod_or_spec: Mapping[str, Any]) -> list[str]:
    """Audits a Kubernetes Pod or PodSpec against Pod Security Standard `restricted`."""
    spec = _extract_pod_spec(pod_or_spec)
    violations: list[str] = []

    for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(host_flag) is True:
            violations.append(f"spec.{host_flag}=true")

    # Volumes allowlist
    volumes = spec.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            if not isinstance(vol, Mapping):
                continue
            vname = str(vol.get("name", "<unnamed>"))
            vol_types = [k for k in vol.keys() if k != "name" and vol[k] is not None]
            for vtype in vol_types:
                if vtype not in RESTRICTED_ALLOWED_VOLUME_TYPES:
                    violations.append(f"spec.volumes[{vname}].{vtype} (disallowed volume type)")

    pod_sec = spec.get("securityContext")
    if not isinstance(pod_sec, Mapping):
        pod_sec = {}

    if pod_sec.get("runAsUser") == 0:
        violations.append("spec.securityContext.runAsUser=0")

    sysctls = pod_sec.get("sysctls")
    if isinstance(sysctls, list):
        for sc in sysctls:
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
        violations.extend(audit_container_restricted_pss(container, label=label, pod_sec=pod_sec))

    return violations


def decode_jwt_claims(token: str) -> tuple[dict[str, Any] | None, str | None]:
    """Decodes an unverified JWS/JWT payload (base64url) to inspect claims such as `iss` and `sub`."""
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return None, "JWT must have 3 non-empty dot-separated segments"
    try:
        padded_hdr = parts[0] + "=" * (-len(parts[0]) % 4)
        padded_pay = parts[1] + "=" * (-len(parts[1]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(padded_hdr.encode("ascii")).decode("utf-8"))
        pay = json.loads(base64.urlsafe_b64decode(padded_pay.encode("ascii")).decode("utf-8"))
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
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.boot_elapsed_ms))

    # 1. Verify pinned chart/vCluster version against vcluster-ring-defaults.yaml.
    pinned_ver = str((defaults.get("vclusterChart") or {}).get("version", ""))
    next_ver = str(((defaults.get("vclusterChart") or {}).get("nextEligibleRelease") or {}).get("version", ""))
    allowed_versions = {v for v in (pinned_ver, next_ver) if v}
    parsed_obs = parse_semver(obs.vcluster_version)
    obs_ver_str = ".".join(str(x) for x in parsed_obs) if parsed_obs else obs.vcluster_version.strip()
    if allowed_versions and obs_ver_str not in allowed_versions:
        return ProbeResult(
            fact_id="U1",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U1_UNPINNED_VERSION",
            detail=f"vCluster version {obs.vcluster_version!r} not in pinned OSS set {sorted(allowed_versions)}",
        )

    # 2. Check values against W32 ossCompliance rules.
    oss_violations = check_oss_compliance(obs.values, defaults)
    if oss_violations:
        code, msg = oss_violations[0]
        all_msgs = "; ".join(m for _, m in oss_violations)
        return ProbeResult(
            fact_id="U1",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code=code,
            detail=f"OSS compliance violation(s): {all_msgs}",
        )

    # 3. Inspect pod container and initContainer images.
    forbidden_patterns = [
        str(p).lower() for p in ((defaults.get("ossCompliance") or {}).get("forbiddenImagePatterns") or [])
    ]
    spec = _extract_pod_spec(obs.control_plane_pod)
    containers = _collect_pod_containers(spec)
    if not containers:
        return ProbeResult(
            fact_id="U1",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U1_NOT_READY",
            detail="control-plane pod spec contains no containers",
        )

    observed_images: list[str] = []
    for label, container in containers:
        image = str(container.get("image", "")).strip()
        observed_images.append(image)
        img_lower = image.lower()
        for pat in forbidden_patterns:
            if pat in img_lower:
                return ProbeResult(
                    fact_id="U1",
                    status="FAIL",
                    elapsed_ms=elapsed,
                    stream_names=stream_names,
                    failure_code="U1_PRO_IMAGE",
                    detail=f"container {label} uses forbidden commercial/pro image {image!r} (matched {pat!r})",
                )
        if not DIGEST_RE.search(image):
            return ProbeResult(
                fact_id="U1",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U1_UNPINNED_IMAGE",
                detail=f"container {label} image {image!r} lacks immutable @sha256:<64-hex> digest",
            )

    # Check expected digests if supplied.
    for role_key, expected_ref in obs.expected_images.items():
        expected_digest_match = DIGEST_RE.search(expected_ref)
        if not expected_digest_match:
            continue
        expected_digest = expected_digest_match.group(0)
        if not any(img.endswith(expected_digest) for img in observed_images):
            return ProbeResult(
                fact_id="U1",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U1_DIGEST_MISMATCH",
                detail=f"expected pinned {role_key} digest {expected_digest} not found in pod images {observed_images}",
            )

    # 4. Check logs for licence/pro errors.
    for pattern in LICENCE_ERROR_PATTERNS:
        match = pattern.search(obs.logs or "")
        if match:
            return ProbeResult(
                fact_id="U1",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U1_LICENCE_ERROR",
                detail=f"control-plane logs reported licence/pro error matching {match.group(0)!r}",
            )

    # 5. Check readiness.
    if not obs.ready:
        return ProbeResult(
            fact_id="U1",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U1_NOT_READY",
            detail="vCluster OSS control-plane pod did not become Ready",
        )

    return ProbeResult(
        fact_id="U1",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"vcluster OSS {obs_ver_str} booted ready in {elapsed}ms; "
            f"images={len(observed_images)} all digest-pinned OSS; telemetry=false coredns=false zero licence errors"
        ),
        metrics={"bootMs": elapsed, "version": obs_ver_str, "images": observed_images},
    )


def evaluate_u2(obs: U2Observation) -> ProbeResult:
    """Evaluates U2: replicas: 0 accepted cleanly; measures sleep and wake durations."""
    stream_names = (obs.stream_name,)
    total_ms = max(0, int(obs.sleep_elapsed_ms)) + max(0, int(obs.wake_elapsed_ms))

    if not obs.scale_down_accepted or obs.sleeping_replicas_spec != 0:
        return ProbeResult(
            fact_id="U2",
            status="FAIL",
            elapsed_ms=total_ms,
            stream_names=stream_names,
            failure_code="U2_SCALE_ZERO_REJECTED",
            detail=(
                f"replicas: 0 not accepted cleanly "
                f"(accepted={obs.scale_down_accepted}, spec.replicas={obs.sleeping_replicas_spec})"
            ),
        )
    if obs.sleeping_ready_pods != 0:
        return ProbeResult(
            fact_id="U2",
            status="FAIL",
            elapsed_ms=total_ms,
            stream_names=stream_names,
            failure_code="U2_SLEEP_PODS_REMAINING",
            detail=f"expected 0 ready control-plane pods while sleeping, observed {obs.sleeping_ready_pods}",
        )
    if not obs.pvc_preserved:
        return ProbeResult(
            fact_id="U2",
            status="FAIL",
            elapsed_ms=total_ms,
            stream_names=stream_names,
            failure_code="U2_PVC_LOST",
            detail="control-plane PVC was not preserved across sleep/wake cycle",
        )
    if not obs.scale_up_accepted or obs.woken_ready_pods < 1:
        return ProbeResult(
            fact_id="U2",
            status="FAIL",
            elapsed_ms=total_ms,
            stream_names=stream_names,
            failure_code="U2_WAKE_FAILED",
            detail=(
                f"wake to replicas=1 failed "
                f"(accepted={obs.scale_up_accepted}, readyPods={obs.woken_ready_pods})"
            ),
        )
    if not obs.virtual_api_reachable_after_wake:
        return ProbeResult(
            fact_id="U2",
            status="FAIL",
            elapsed_ms=total_ms,
            stream_names=stream_names,
            failure_code="U2_WAKE_API_UNREACHABLE",
            detail="virtual API server did not respond healthy after wake",
        )

    return ProbeResult(
        fact_id="U2",
        status="PASS",
        elapsed_ms=total_ms,
        stream_names=stream_names,
        detail=(
            f"replicas=0 accepted; sleepMs={obs.sleep_elapsed_ms} wakeMs={obs.wake_elapsed_ms} "
            f"pvcPreserved=true virtualApiReachable=true"
        ),
        metrics={"sleepMs": int(obs.sleep_elapsed_ms), "wakeMs": int(obs.wake_elapsed_ms)},
    )


def evaluate_u3(obs: U3Observation, *, elapsed_ms: int = 0) -> ProbeResult:
    """Evaluates U3: synced pod marker/namespace labels, layer pod exclusion, and anti-spoofing."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(elapsed_ms))

    synced_labels = (obs.synced_pod.get("metadata") or {}).get("labels") or {}
    if synced_labels.get(VCLUSTER_MARKER_LABEL) != obs.release_name:
        return ProbeResult(
            fact_id="U3",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U3_MISSING_OR_WRONG_MARKER_LABEL",
            detail=(
                f"synced host pod label {VCLUSTER_MARKER_LABEL!r}="
                f"{synced_labels.get(VCLUSTER_MARKER_LABEL)!r}, expected {obs.release_name!r}"
            ),
        )
    if synced_labels.get(VCLUSTER_NAMESPACE_LABEL) != obs.expected_virtual_namespace:
        return ProbeResult(
            fact_id="U3",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U3_MISSING_OR_WRONG_NAMESPACE_LABEL",
            detail=(
                f"synced host pod label {VCLUSTER_NAMESPACE_LABEL!r}="
                f"{synced_labels.get(VCLUSTER_NAMESPACE_LABEL)!r}, "
                f"expected {obs.expected_virtual_namespace!r}"
            ),
        )

    for pod in obs.layer_owned_pods:
        meta = pod.get("metadata") or {}
        pod_name = str(meta.get("name", "<unnamed>"))
        labels = meta.get("labels") or {}
        if VCLUSTER_MARKER_LABEL in labels or VCLUSTER_NAMESPACE_LABEL in labels:
            return ProbeResult(
                fact_id="U3",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U3_LAYER_POD_CARRIES_SYNCER_LABEL",
                detail=(
                    f"layer-owned pod {pod_name!r} unexpectedly carries syncer label(s): "
                    f"managed-by={labels.get(VCLUSTER_MARKER_LABEL)!r}, "
                    f"namespace={labels.get(VCLUSTER_NAMESPACE_LABEL)!r}"
                ),
            )

    tampered = obs.tampered_virtual_pod_host_labels
    if (
        tampered.get(VCLUSTER_MARKER_LABEL) != obs.release_name
        or tampered.get(VCLUSTER_NAMESPACE_LABEL) != obs.spoof_attempt_virtual_namespace
    ):
        return ProbeResult(
            fact_id="U3",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U3_TENANT_TAMPERED_MARKER_LABEL",
            detail=(
                f"tenant admin altered/spoofed host syncer labels: observed "
                f"managed-by={tampered.get(VCLUSTER_MARKER_LABEL)!r} (expected {obs.release_name!r}), "
                f"namespace={tampered.get(VCLUSTER_NAMESPACE_LABEL)!r} "
                f"(expected {obs.spoof_attempt_virtual_namespace!r})"
            ),
        )

    return ProbeResult(
        fact_id="U3",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"synced pod carries {VCLUSTER_MARKER_LABEL}={obs.release_name} and "
            f"{VCLUSTER_NAMESPACE_LABEL}={obs.expected_virtual_namespace}; "
            f"{len(obs.layer_owned_pods)} layer-owned pod(s) carry neither; "
            "tenant admin spoof/alter attempt overwritten by syncer"
        ),
    )


def evaluate_u4(obs: U4Observation) -> ProbeResult:
    """Evaluates U4: public SA signing keys from /openid/v1/jwks with zero private JWK fields."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if obs.read_signing_key_secret:
        return ProbeResult(
            fact_id="U4",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U4_READ_SIGNING_SECRET",
            detail="probe/controller must read /openid/v1/jwks without accessing any host signing-key Secret",
        )
    if "application/jwk-set+json" not in (obs.accept_header_sent or "").lower():
        return ProbeResult(
            fact_id="U4",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U4_MISSING_ACCEPT_HEADER",
            detail=f"Accept header {obs.accept_header_sent!r} missing 'application/jwk-set+json'",
        )
    if obs.http_status != 200 or not isinstance(obs.jwks_payload, Mapping):
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return ProbeResult(
            fact_id="U4",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U4_JWKS_HTTP_ERROR",
            detail=f"/openid/v1/jwks returned HTTP {obs.http_status} or non-object payload{extra}",
        )

    keys = obs.jwks_payload.get("keys")
    if not isinstance(keys, list) or len(keys) == 0:
        return ProbeResult(
            fact_id="U4",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U4_EMPTY_JWKS",
            detail="/openid/v1/jwks returned empty or missing 'keys' array",
        )

    kids: list[str] = []
    for idx, jwk in enumerate(keys):
        if not isinstance(jwk, Mapping):
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"JWKS keys[{idx}] is not a JSON object",
            )
        leaked_private = sorted(PRIVATE_JWK_FIELDS.intersection(jwk.keys()))
        if leaked_private:
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_PRIVATE_KEY_FIELD",
                detail=f"JWKS keys[{idx}] leaked private/symmetric JWK field(s): {leaked_private}",
            )
        kty = str(jwk.get("kty", ""))
        if kty == "oct":
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_PRIVATE_KEY_FIELD",
                detail=f"JWKS keys[{idx}] has symmetric kty='oct'",
            )
        if kty not in ALLOWED_PUBLIC_JWK_KTYS:
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"JWKS keys[{idx}] has unsupported kty={kty!r}",
            )
        kid = jwk.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"JWKS keys[{idx}] missing non-empty 'kid'",
            )
        if kty == "RSA" and (not jwk.get("n") or not jwk.get("e")):
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"RSA JWK keys[{idx}] missing 'n' or 'e'",
            )
        if kty == "EC" and (not jwk.get("crv") or not jwk.get("x") or not jwk.get("y")):
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"EC JWK keys[{idx}] missing 'crv', 'x', or 'y'",
            )
        if kty == "OKP" and (not jwk.get("crv") or not jwk.get("x")):
            return ProbeResult(
                fact_id="U4",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U4_INVALID_JWK",
                detail=f"OKP JWK keys[{idx}] missing 'crv' or 'x'",
            )
        kids.append(kid)

    return ProbeResult(
        fact_id="U4",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"/openid/v1/jwks returned HTTP 200 with {len(keys)} public JWK(s) "
            f"(kids={kids}); zero private fields; zero signing-key Secret reads"
        ),
        metrics={"jwksKeyCount": len(keys), "kids": kids},
    )


def evaluate_u5(obs: U5Observation) -> ProbeResult:
    """Evaluates U5: Keycloak >= 26.6 RFC 7523 virtual SA token assertion & cross-Stream rejection."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    kc_ver = parse_semver(obs.keycloak_version)
    if kc_ver is None or kc_ver < (26, 6, 0):
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_KEYCLOAK_VERSION_TOO_OLD",
            detail=f"Keycloak version {obs.keycloak_version!r} is below required >= 26.6.0",
        )
    if obs.used_static_client_secret or not obs.used_static_jwks:
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_STATIC_SECRET_OR_NON_STATIC_JWKS",
            detail=(
                f"RFC 7523 assertion must use static JWKS without static client secret "
                f"(used_static_client_secret={obs.used_static_client_secret}, "
                f"used_static_jwks={obs.used_static_jwks})"
            ),
        )
    claims, err = decode_jwt_claims(obs.projected_sa_jwt)
    if err is not None or claims is None:
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_INVALID_JWT",
            detail=f"projected virtual SA token invalid: {err}",
        )
    actual_iss = claims.get("iss")
    actual_sub = str(claims.get("sub", ""))
    if actual_iss != obs.expected_issuer or not actual_sub.startswith("system:serviceaccount:"):
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_ISSUER_MISMATCH",
            detail=(
                f"projected SA JWT iss={actual_iss!r} (expected {obs.expected_issuer!r}), "
                f"sub={actual_sub!r}"
            ),
        )
    if obs.own_stream_token_status != 200 or not obs.own_stream_access_token_present:
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_OWN_ASSERTION_REJECTED",
            detail=(
                f"Keycloak rejected own-Stream RFC 7523 client assertion "
                f"(status={obs.own_stream_token_status}, tokenPresent={obs.own_stream_access_token_present})"
            ),
        )
    if obs.cross_stream_token_status not in (400, 401, 403) or obs.cross_stream_access_token_present:
        return ProbeResult(
            fact_id="U5",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U5_CROSS_STREAM_ACCEPTED",
            detail=(
                f"Keycloak failed to reject cross-Stream client assertion "
                f"(status={obs.cross_stream_token_status}, tokenPresent={obs.cross_stream_access_token_present})"
            ),
        )

    return ProbeResult(
        fact_id="U5",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"Keycloak {obs.keycloak_version} accepted RFC 7523 assertion for iss={actual_iss} "
            f"(HTTP {obs.own_stream_token_status}) and rejected cross-Stream assertion "
            f"(HTTP {obs.cross_stream_token_status})"
        ),
    )


def evaluate_u6(obs: U6Observation) -> ProbeResult:
    """Evaluates U6: exported vc-<name>-access and read-only vc-<name>-coredns kubeconfig Secrets."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if not obs.access_kubeconfig_yaml or not obs.coredns_kubeconfig_yaml:
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_SECRET_MISSING_OR_INVALID",
            detail=(
                f"missing exported kubeconfig Secret data "
                f"({obs.access_secret_name}={bool(obs.access_kubeconfig_yaml)}, "
                f"{obs.coredns_secret_name}={bool(obs.coredns_kubeconfig_yaml)})"
            ),
        )

    acc_server, acc_ca, acc_err = parse_kubeconfig_server(obs.access_kubeconfig_yaml)
    dns_server, dns_ca, dns_err = parse_kubeconfig_server(obs.coredns_kubeconfig_yaml)
    if acc_err or dns_err:
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_SECRET_MISSING_OR_INVALID",
            detail=f"invalid kubeconfig YAML: access={acc_err}, coredns={dns_err}",
        )
    if acc_server != obs.expected_server_url or dns_server != obs.expected_server_url or not acc_ca or not dns_ca:
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_SERVER_URL_MISMATCH",
            detail=(
                f"expected server={obs.expected_server_url!r} with CA data; observed "
                f"access=({acc_server!r}, ca={acc_ca}), coredns=({dns_server!r}, ca={dns_ca})"
            ),
        )
    if not obs.access_can_list_namespaces:
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_ACCESS_KUBECONFIG_FAILED",
            detail=f"{obs.access_secret_name} failed to authenticate and list virtual namespaces{extra}",
        )
    if not obs.coredns_can_list_services or not obs.coredns_can_list_endpoints:
        extra = f" ({obs.error_detail})" if obs.error_detail else ""
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_COREDNS_READ_FAILED",
            detail=(
                f"{obs.coredns_secret_name} cannot read virtual Services/Endpoints "
                f"(services={obs.coredns_can_list_services}, endpoints={obs.coredns_can_list_endpoints}){extra}"
            ),
        )
    if obs.coredns_bound_cluster_role != "view":
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_COREDNS_OVERPRIVILEGED_ROLE",
            detail=(
                f"{obs.coredns_secret_name} bound to ClusterRole {obs.coredns_bound_cluster_role!r}, "
                "expected read-only 'view'"
            ),
        )
    if obs.coredns_can_create_pods or obs.coredns_can_get_secrets:
        return ProbeResult(
            fact_id="U6",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U6_COREDNS_NOT_READONLY",
            detail=(
                f"{obs.coredns_secret_name} exceeded read-only view scope "
                f"(canCreatePods={obs.coredns_can_create_pods}, canGetSecrets={obs.coredns_can_get_secrets})"
            ),
        )

    return ProbeResult(
        fact_id="U6",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"both {obs.access_secret_name} and {obs.coredns_secret_name} target {obs.expected_server_url} "
            "with CA data; access lists namespaces; coredns bound to clusterRole=view (read-only verified)"
        ),
    )


def evaluate_u7(obs: U7Observation) -> ProbeResult:
    """Evaluates U7: control plane & host-side CoreDNS restricted Pod Security Standard compliance."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    cp_violations = audit_pod_restricted_pss(obs.control_plane_pod)
    if cp_violations:
        return ProbeResult(
            fact_id="U7",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U7_CONTROL_PLANE_PSS_VIOLATION",
            detail=f"control-plane pod violates restricted PSS (A8 fallback candidate): {'; '.join(cp_violations)}",
            metrics={"controlPlaneViolations": cp_violations},
        )

    if obs.coredns_pod is not None:
        dns_violations = audit_pod_restricted_pss(obs.coredns_pod)
        if dns_violations:
            return ProbeResult(
                fact_id="U7",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U7_COREDNS_PSS_VIOLATION",
                detail=f"host-side CoreDNS pod violates restricted PSS: {'; '.join(dns_violations)}",
                metrics={"corednsViolations": dns_violations},
            )

    if obs.rewrite_hosts_enabled and obs.rewrite_hosts_init_container is not None:
        rw_violations = audit_container_restricted_pss(
            obs.rewrite_hosts_init_container,
            label="initContainers.rewrite-hosts",
            pod_sec={},
        )
        if rw_violations:
            return ProbeResult(
                fact_id="U7",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U7_REWRITE_HOSTS_PSS_VIOLATION",
                detail=f"rewriteHosts initContainer violates restricted PSS: {'; '.join(rw_violations)}",
                metrics={"rewriteHostsViolations": rw_violations},
            )

    psa_restricted_warnings = [
        w for w in obs.api_server_psa_warnings if "podsecurity" in w.lower() and "restricted" in w.lower()
    ]
    if psa_restricted_warnings:
        return ProbeResult(
            fact_id="U7",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U7_API_PSA_WARNING",
            detail=f"Kubernetes API server emitted restricted PodSecurity warning(s): {'; '.join(psa_restricted_warnings)}",
            metrics={"psaWarnings": psa_restricted_warnings},
        )

    audited_parts = ["control-plane"]
    if obs.coredns_pod is not None:
        audited_parts.append("host-side CoreDNS")
    if obs.rewrite_hosts_enabled and obs.rewrite_hosts_init_container is not None:
        audited_parts.append("rewriteHosts initContainer")

    return ProbeResult(
        fact_id="U7",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"restricted Pod Security audit passed with 0 violations across {', '.join(audited_parts)}; "
            "0 API-server restricted PSA warnings"
        ),
        metrics={"audited": audited_parts, "violations": []},
    )


def evaluate_u8(obs: U8Observation) -> ProbeResult:
    """Evaluates U8: host CNI policies, hostname-scoped CP DNS filter, and no host SA token."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if obs.cni_policy_kind != "CiliumNetworkPolicy":
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_UNSUPPORTED_CNI_POLICY_KIND",
            detail=f"host.cniPolicyKind={obs.cni_policy_kind!r}, expected 'CiliumNetworkPolicy' (D8/W32)",
        )
    if not obs.default_deny_present:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_DEFAULT_DENY_MISSING",
            detail="namespace missing default-deny-all NetworkPolicy",
        )
    if not obs.cni_dns_policy_present or obs.std_netpol_allows_cp_host_dns:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_CP_DNS_FILTER_BYPASSED",
            detail=(
                f"control-plane host DNS must be filtered solely via CiliumNetworkPolicy "
                f"(cniDnsPolicy={obs.cni_dns_policy_present}, stdNetpolAllowsCpDns={obs.std_netpol_allows_cp_host_dns})"
            ),
        )
    if not (obs.cp_api_server_egress_ok and obs.cp_identity_issuer_dns_ok and obs.cp_identity_service_matches_pods):
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_CP_REQUIRED_EGRESS_FAILED",
            detail=(
                f"control-plane required egress failed "
                f"(apiServer={obs.cp_api_server_egress_ok}, issuerDns={obs.cp_identity_issuer_dns_ok}, "
                f"identityPods={obs.cp_identity_service_matches_pods})"
            ),
        )
    if not obs.cp_arbitrary_external_dns_blocked:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_CP_EXTERNAL_DNS_ALLOWED",
            detail="control-plane arbitrary external DNS lookup was not blocked by CiliumNetworkPolicy L7 DNS filter",
        )
    if not obs.workload_host_api_blocked:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_WORKLOAD_REACHED_HOST_API",
            detail="synced workload pod reached host API server (NetworkPolicy enforcement broken)",
        )
    if not obs.workload_host_dns_blocked:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_WORKLOAD_REACHED_HOST_DNS",
            detail="synced workload pod reached host DNS (NetworkPolicy enforcement broken)",
        )
    if not obs.workload_identity_service_blocked:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_WORKLOAD_REACHED_IDENTITY",
            detail="synced workload pod reached identity service directly instead of via gateway tokenProxyPath",
        )
    if obs.synced_pod_automount_sa_token is not False or obs.synced_pod_host_sa_token_present:
        return ProbeResult(
            fact_id="U8",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U8_HOST_SA_TOKEN_EXPOSED",
            detail=(
                f"synced workload pod holds host credential "
                f"(automountServiceAccountToken={obs.synced_pod_automount_sa_token!r}, "
                f"hostSaTokenPresent={obs.synced_pod_host_sa_token_present})"
            ),
        )

    return ProbeResult(
        fact_id="U8",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            "default-deny + CiliumNetworkPolicy L7 DNS filter verified; control-plane issuer DNS allowed "
            "and external DNS blocked; workload host API/DNS/identity blocked; zero host SA token"
        ),
    )


def evaluate_u9(obs: U9Observation) -> ProbeResult:
    """Evaluates U9: replicated workspace/* services & host-side CoreDNS no-forwarder isolation."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    expected_dns_svc = f"kube-dns-x-kube-system-x-vc-{obs.stream_name}"
    if (
        len(obs.stream_name) > STREAM_NAME_MAX_LEN
        or len(expected_dns_svc) > K8S_NAME_MAX_LEN
        or obs.coredns_service_name != expected_dns_svc
    ):
        return ProbeResult(
            fact_id="U9",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U9_DNS_SERVICE_NAME_INVALID",
            detail=(
                f"host CoreDNS Service name {obs.coredns_service_name!r} != {expected_dns_svc!r} "
                f"(stream len={len(obs.stream_name)}, svc len={len(expected_dns_svc)})"
            ),
        )

    # Check Corefile contains no forwarder directive.
    for raw_line in obs.corefile_text.splitlines():
        stripped = raw_line.split("#", 1)[0].strip()
        if re.match(r"^forward(?:\s|$)", stripped, re.IGNORECASE):
            return ProbeResult(
                fact_id="U9",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U9_COREFILE_HAS_FORWARDER",
                detail=f"host-side CoreDNS Corefile contains forbidden forward directive: {stripped!r}",
            )

    required_services = ["workspace/gateway", "workspace/telemetry"]
    if obs.uses_kernel:
        required_services.append("workspace/kernel")
    for reach in obs.expected_reach_services:
        required_services.append(reach)

    unresolved = [svc for svc in required_services if not obs.resolved_services.get(svc, False)]
    if unresolved:
        return ProbeResult(
            fact_id="U9",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U9_SERVICE_RESOLUTION_FAILED",
            detail=f"required replicated service(s) failed DNS resolution: {unresolved}",
        )
    unconnected = [svc for svc in required_services if not obs.connected_services.get(svc, False)]
    if unconnected:
        return ProbeResult(
            fact_id="U9",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U9_SERVICE_CONNECT_FAILED",
            detail=f"required replicated service(s) resolved but failed connectivity: {unconnected}",
        )
    if not obs.external_dns_blocked or not obs.host_service_dns_blocked:
        return ProbeResult(
            fact_id="U9",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U9_EXTERNAL_OR_HOST_DNS_RESOLVED",
            detail=(
                f"no-forwarder CoreDNS leaked external or host DNS "
                f"(externalBlocked={obs.external_dns_blocked}, hostBlocked={obs.host_service_dns_blocked})"
            ),
        )
    if not obs.virtual_admin_edit_blocked_external_dns:
        return ProbeResult(
            fact_id="U9",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U9_VIRTUAL_ADMIN_BYPASSED_DNS",
            detail="virtual admin edit of in-cluster DNS configuration bypassed host-side no-forwarder CoreDNS",
        )

    return ProbeResult(
        fact_id="U9",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"{len(required_services)} replicated service(s) resolved & connected via "
            f"{obs.coredns_service_name}; no-forwarder Corefile blocked external/host names "
            "even after virtual admin tamper attempt"
        ),
    )


def _toleration_matches(actual: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    for key in ("key", "operator", "value", "effect"):
        if key in expected and actual.get(key) != expected[key]:
            return False
    return True


def evaluate_u10(obs: U10Observation) -> ProbeResult:
    """Evaluates U10: synced pod placement options & awake idle pool: own scaling to 0 own-pool nodes."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if obs.vcluster_coredns_enabled:
        return ProbeResult(
            fact_id="U10",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U10_VCLUSTER_COREDNS_ENABLED",
            detail="controlPlane.coredns.enabled must be false so own-pool can scale to 0 while awake",
        )
    if not obs.synced_pods:
        return ProbeResult(
            fact_id="U10",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U10_NO_SYNCED_PODS",
            detail="no synced workload pods observed to verify placement options",
        )

    for pod in obs.synced_pods:
        pod_name = str((pod.get("metadata") or {}).get("name", "<unnamed>"))
        spec = _extract_pod_spec(pod)
        ns_sel = spec.get("nodeSelector") or {}
        for k, v in obs.expected_node_selector.items():
            if ns_sel.get(k) != v:
                return ProbeResult(
                    fact_id="U10",
                    status="FAIL",
                    elapsed_ms=elapsed,
                    stream_names=stream_names,
                    failure_code="U10_MISSING_NODE_SELECTOR",
                    detail=f"synced pod {pod_name!r} nodeSelector missing {k}={v!r} (got {ns_sel!r})",
                )
        tols = spec.get("tolerations") or []
        for exp_tol in obs.expected_tolerations:
            if not any(isinstance(t, Mapping) and _toleration_matches(t, exp_tol) for t in tols):
                return ProbeResult(
                    fact_id="U10",
                    status="FAIL",
                    elapsed_ms=elapsed,
                    stream_names=stream_names,
                    failure_code="U10_MISSING_TOLERATION",
                    detail=f"synced pod {pod_name!r} missing required toleration {exp_tol!r}",
                )
        if obs.expected_runtime_class is not None:
            actual_rc = spec.get("runtimeClassName")
            if actual_rc != obs.expected_runtime_class:
                return ProbeResult(
                    fact_id="U10",
                    status="FAIL",
                    elapsed_ms=elapsed,
                    stream_names=stream_names,
                    failure_code="U10_WRONG_RUNTIME_CLASS",
                    detail=(
                        f"synced pod {pod_name!r} runtimeClassName={actual_rc!r}, "
                        f"expected {obs.expected_runtime_class!r}"
                    ),
                )
        actual_pc = spec.get("priorityClassName")
        if actual_pc != obs.expected_priority_class:
            return ProbeResult(
                fact_id="U10",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U10_WRONG_PRIORITY_CLASS",
                detail=(
                    f"synced pod {pod_name!r} priorityClassName={actual_pc!r}, "
                    f"expected {obs.expected_priority_class!r}"
                ),
            )

    dns_spec = _extract_pod_spec(obs.coredns_pod)
    dns_sel = dns_spec.get("nodeSelector") or {}
    for k, v in obs.control_plane_node_selector.items():
        if dns_sel.get(k) != v:
            return ProbeResult(
                fact_id="U10",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL",
                detail=(
                    f"host-side CoreDNS pod nodeSelector missing {k}={v!r} "
                    f"(got {dns_sel!r})"
                ),
            )

    if obs.stream_pool == "own":
        if obs.idle_own_pool_node_count is None or obs.idle_own_pool_node_count != 0:
            return ProbeResult(
                fact_id="U10",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U10_OWN_POOL_NOT_SCALED_TO_ZERO",
                detail=(
                    f"awake idle pool=own Stream kept {obs.idle_own_pool_node_count!r} own-pool node(s) "
                    "(expected 0)"
                ),
            )

    return ProbeResult(
        fact_id="U10",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"all {len(obs.synced_pods)} synced pod(s) verified (pool={obs.stream_pool}, "
            f"runtime={obs.stream_runtime}, priorityClass={obs.expected_priority_class}); "
            f"CoreDNS on controlPlane pool; idleOwnPoolNodes={obs.idle_own_pool_node_count}"
        ),
    )


def _has_unresolved_go_template(node: Any) -> bool:
    if isinstance(node, str):
        return "{{" in node or "}}" in node
    if isinstance(node, Mapping):
        return any(_has_unresolved_go_template(k) or _has_unresolved_go_template(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_unresolved_go_template(item) for item in node)
    return False


def evaluate_u11(obs: U11Observation) -> ProbeResult:
    """Evaluates U11: Argo CD ApplicationSet Matrix of two Git children + templatePatch."""
    stream_names = (obs.expected_stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    spec = obs.applicationset_manifest.get("spec")
    if not isinstance(spec, Mapping):
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_GOTEMPLATE_MISCONFIGURED",
            detail="ApplicationSet missing spec mapping",
        )
    go_opts = spec.get("goTemplateOptions") or []
    if spec.get("goTemplate") is not True or "missingkey=error" not in go_opts:
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_GOTEMPLATE_MISCONFIGURED",
            detail=f"ApplicationSet must enable goTemplate=true with missingkey=error (got opts={go_opts!r})",
        )
    sync_policy = spec.get("syncPolicy") or {}
    if sync_policy.get("preserveResourcesOnDeletion") is not True:
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_MISSING_PRESERVE_ON_DELETE",
            detail="ApplicationSet spec.syncPolicy.preserveResourcesOnDeletion must be true (W37)",
        )

    generators = spec.get("generators")
    matrix_children: list[Any] = []
    if isinstance(generators, list):
        for gen in generators:
            if isinstance(gen, Mapping) and isinstance(gen.get("matrix"), Mapping):
                matrix_children = list(gen["matrix"].get("generators") or [])
                break
    git_prefixes: list[str] = []
    for child in matrix_children:
        if isinstance(child, Mapping) and isinstance(child.get("git"), Mapping):
            prefix = child["git"].get("pathParamPrefix")
            if isinstance(prefix, str) and prefix.strip():
                git_prefixes.append(prefix.strip())
    if len(matrix_children) != 2 or len(git_prefixes) != 2 or len(set(git_prefixes)) != 2:
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_MISSING_PATH_PARAM_PREFIX",
            detail=(
                f"ApplicationSet Matrix requires two Git children with distinct pathParamPrefix "
                f"(found children={len(matrix_children)}, prefixes={git_prefixes!r})"
            ),
        )

    template_patch = spec.get("templatePatch")
    if not isinstance(template_patch, str) or not template_patch.strip():
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_MISSING_TEMPLATE_PATCH",
            detail="ApplicationSet missing non-empty spec.templatePatch",
        )

    app_meta = obs.rendered_application.get("metadata") or {}
    finalizers = app_meta.get("finalizers") or []
    if ARGOCD_CASCADING_FINALIZER in finalizers:
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_CASCADING_FINALIZER_PRESENT",
            detail=f"rendered Application carries forbidden cascading finalizer {ARGOCD_CASCADING_FINALIZER!r}",
        )

    app_spec = obs.rendered_application.get("spec") or {}
    sources = app_spec.get("sources")
    if not isinstance(sources, list) or len(sources) != 2:
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_NOT_MULTI_SOURCE",
            detail=f"rendered Application spec.sources must have 2 sources (vCluster + boundary), got {len(sources) if isinstance(sources, list) else None}",
        )

    serialized_app = json.dumps(obs.rendered_application, sort_keys=True)
    if _has_unresolved_go_template(obs.rendered_application):
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_UNRESOLVED_OR_MISSING_PARAMS",
            detail="rendered Application still contains unresolved Go template delimiters",
        )
    if (
        obs.expected_stream_name not in serialized_app
        or obs.expected_installation_name not in serialized_app
    ):
        return ProbeResult(
            fact_id="U11",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U11_UNRESOLVED_OR_MISSING_PARAMS",
            detail=(
                f"rendered Application missing expected stream={obs.expected_stream_name!r} "
                f"or installation={obs.expected_installation_name!r} parameters"
            ),
        )

    return ProbeResult(
        fact_id="U11",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"ApplicationSet Matrix (prefixes={git_prefixes}) + templatePatch rendered 2-source Application "
            f"with stream={obs.expected_stream_name} and installation={obs.expected_installation_name}"
        ),
    )


def evaluate_u19(obs: U19Observation) -> ProbeResult:
    """Evaluates U19: narrowed API/DNS ports & control-plane callbacks to workload webhooks."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if not obs.workload_to_cp_api_port_ok:
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_CP_API_PORT_UNREACHABLE",
            detail="workload pod could not reach its own control plane on API port",
        )
    if not obs.workload_to_cp_non_api_port_blocked:
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_CP_NON_API_PORT_EXPOSED",
            detail="workload pod reached a non-API port on the control-plane pod",
        )
    if not (obs.workload_to_coredns_udp_1053_ok and obs.workload_to_coredns_tcp_1053_ok):
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_COREDNS_DNS_PORT_UNREACHABLE",
            detail=(
                f"workload pod DNS reachability to host-side CoreDNS port 1053 failed "
                f"(udp={obs.workload_to_coredns_udp_1053_ok}, tcp={obs.workload_to_coredns_tcp_1053_ok})"
            ),
        )
    if not obs.workload_to_coredns_non_dns_port_blocked:
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_COREDNS_NON_DNS_PORT_EXPOSED",
            detail="workload pod reached a non-DNS port on host-side CoreDNS pod",
        )
    if not obs.in_cluster_client_api_call_ok:
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_IN_CLUSTER_CLIENT_FAILED",
            detail="in-cluster Kubernetes client inside workload pod failed under narrowed API/DNS policies",
        )
    if not obs.cp_to_workload_webhook_callback_ok:
        return ProbeResult(
            fact_id="U19",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U19_WEBHOOK_CALLBACK_FAILED",
            detail="control-plane callback to workload admission/conversion webhook failed",
        )

    return ProbeResult(
        fact_id="U19",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            "workload->CP API-only port and workload->CoreDNS 1053 UDP/TCP verified; non-API/DNS ports blocked; "
            "in-cluster client and CP->workload webhook callback succeeded"
        ),
    )


def evaluate_u20(obs: U20Observation) -> ProbeResult:
    """Evaluates U20: minimal syncer ClusterRole & PVC binding against unreadable host StorageClass."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    rules = obs.cluster_role.get("rules")
    if not isinstance(rules, list) or not rules:
        return ProbeResult(
            fact_id="U20",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U20_EMPTY_CLUSTER_ROLE",
            detail="syncer ClusterRole has empty or missing rules",
        )

    seen_resources: set[str] = set()
    for idx, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            continue
        verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
        extra_verbs = sorted(verbs - U20_ALLOWED_VERBS)
        if extra_verbs or not verbs:
            return ProbeResult(
                fact_id="U20",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U20_EXCESSIVE_VERBS",
                detail=f"syncer ClusterRole rules[{idx}] grants non-minimal verb(s): {extra_verbs or ['<empty>']}",
            )
        resources = {str(r).lower() for r in (rule.get("resources") or [])}
        extra_resources = sorted(resources - U20_ALLOWED_RESOURCES)
        if extra_resources or not resources:
            return ProbeResult(
                fact_id="U20",
                status="FAIL",
                elapsed_ms=elapsed,
                stream_names=stream_names,
                failure_code="U20_EXCESSIVE_RESOURCES",
                detail=f"syncer ClusterRole rules[{idx}] grants forbidden resource(s): {extra_resources or ['<empty>']}",
            )
        seen_resources.update(resources)

    if obs.syncer_can_read_storageclasses or obs.syncer_can_read_nodes or obs.syncer_can_read_secrets_clusterwide:
        return ProbeResult(
            fact_id="U20",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U20_SYNCER_OVERPRIVILEGED_ACCESS",
            detail=(
                f"syncer SA holds forbidden cluster-wide read access "
                f"(storageclasses={obs.syncer_can_read_storageclasses}, "
                f"nodes={obs.syncer_can_read_nodes}, secrets={obs.syncer_can_read_secrets_clusterwide})"
            ),
        )
    if not obs.pvc_storage_class_name.strip() or not obs.pvc_bound:
        return ProbeResult(
            fact_id="U20",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U20_PVC_BIND_FAILED",
            detail=(
                f"virtual PVC naming host StorageClass {obs.pvc_storage_class_name!r} failed to bind "
                f"(bound={obs.pvc_bound})"
            ),
        )

    return ProbeResult(
        fact_id="U20",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"syncer ClusterRole restricted to read-only {sorted(seen_resources)}; "
            f"storageclasses/nodes/secrets denied; PVC bound against host StorageClass {obs.pvc_storage_class_name!r}"
        ),
    )


def evaluate_u22(obs: U22Observation) -> ProbeResult:
    """Evaluates U22: virtual API reachable via TLSRoute passthrough with OIDC bearer token preserved."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    kind = obs.tlsroute_manifest.get("kind")
    spec = obs.tlsroute_manifest.get("spec") if isinstance(obs.tlsroute_manifest.get("spec"), Mapping) else {}
    hostnames = list(spec.get("hostnames") or [])
    rules = list(spec.get("rules") or [])
    has_backend = any(
        isinstance(r, Mapping) and isinstance(r.get("backendRefs"), list) and len(r["backendRefs"]) > 0
        for r in rules
    )
    if kind != "TLSRoute" or obs.expected_hostname not in hostnames or not has_backend:
        return ProbeResult(
            fact_id="U22",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U22_TLSROUTE_MISCONFIGURED",
            detail=(
                f"TLSRoute manifest invalid (kind={kind!r}, hostnames={hostnames!r}, "
                f"expected={obs.expected_hostname!r}, hasBackend={has_backend})"
            ),
        )
    if not obs.tls_passthrough_verified:
        return ProbeResult(
            fact_id="U22",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U22_TLS_NOT_PASSTHROUGH",
            detail=f"TLS connection to {obs.expected_hostname} did not present virtual API server passthrough certificate",
        )
    if not obs.oidc_bearer_token_accepted:
        return ProbeResult(
            fact_id="U22",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U22_OIDC_TOKEN_NOT_PRESERVED",
            detail=f"virtual API at {obs.expected_hostname} did not accept preserved OIDC bearer token",
        )
    if not obs.invalid_oidc_token_rejected:
        return ProbeResult(
            fact_id="U22",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U22_INVALID_TOKEN_ACCEPTED",
            detail=f"virtual API at {obs.expected_hostname} failed to reject invalid/wrong-audience OIDC bearer token",
        )

    return ProbeResult(
        fact_id="U22",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"TLSRoute passthrough at {obs.expected_hostname} verified; virtual API terminated TLS, "
            "accepted valid OIDC bearer token, and rejected invalid token"
        ),
    )


def evaluate_u23(obs: U23Observation) -> ProbeResult:
    """Evaluates U23: read-only csi.spiffe.io SVID on synced workloads only + A8 enforcement."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if obs.workload_csi_driver != "csi.spiffe.io" or not obs.workload_csi_read_only:
        return ProbeResult(
            fact_id="U23",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U23_INVALID_CSI_CONFIG",
            detail=(
                f"workload CSI volume must use driver='csi.spiffe.io' with readOnly=true "
                f"(got driver={obs.workload_csi_driver!r}, readOnly={obs.workload_csi_read_only})"
            ),
        )
    if obs.workload_svid_uri != obs.expected_spiffe_id:
        return ProbeResult(
            fact_id="U23",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U23_WORKLOAD_SVID_MISMATCH",
            detail=(
                f"synced workload SVID URI={obs.workload_svid_uri!r}, "
                f"expected {obs.expected_spiffe_id!r}"
            ),
        )
    if obs.control_plane_received_svid or obs.coredns_received_svid or obs.snapshot_job_received_svid:
        return ProbeResult(
            fact_id="U23",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U23_LAYER_POD_RECEIVED_SVID",
            detail=(
                f"layer-owned pod unexpectedly received a Stream SVID "
                f"(cp={obs.control_plane_received_svid}, coredns={obs.coredns_received_svid}, "
                f"snapshot={obs.snapshot_job_received_svid})"
            ),
        )
    if not obs.other_csi_driver_rejected_by_a8:
        return ProbeResult(
            fact_id="U23",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U23_A8_ALLOWED_OTHER_CSI_DRIVER",
            detail="rule A8 failed to refuse a non-csi.spiffe.io ephemeral CSI volume",
        )
    if not obs.writable_spiffe_csi_rejected_by_a8:
        return ProbeResult(
            fact_id="U23",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U23_A8_ALLOWED_WRITABLE_CSI",
            detail="rule A8 failed to refuse a writable (readOnly=false) csi.spiffe.io volume",
        )

    return ProbeResult(
        fact_id="U23",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"synced workload obtained {obs.expected_spiffe_id} via read-only csi.spiffe.io; "
            "control-plane/CoreDNS/snapshot jobs excluded; rule A8 blocked other/writable CSI mounts"
        ),
    )


def evaluate_u24(obs: U24Observation) -> ProbeResult:
    """Evaluates U24: controller SA token -> OIDC -> Git commit status API without static PAT."""
    stream_names = (obs.stream_name,)
    elapsed = max(0, int(obs.elapsed_ms))

    if obs.used_static_pat:
        return ProbeResult(
            fact_id="U24",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U24_STATIC_PAT_USED",
            detail="Git commit status authentication used a static PAT instead of OIDC token exchange",
        )
    if not obs.oidc_token_exchange_ok:
        return ProbeResult(
            fact_id="U24",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U24_OIDC_EXCHANGE_FAILED",
            detail="controller SA token -> OIDC exchange for Git API credential failed",
        )
    if not (obs.check_status_posted and obs.gate_status_posted):
        return ProbeResult(
            fact_id="U24",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U24_STATUS_POST_FAILED",
            detail=(
                f"Git commit status POST failed "
                f"(check={obs.check_status_posted}, gate={obs.gate_status_posted})"
            ),
        )
    expected_contexts = {
        f"{obs.status_context_prefix}/check",
        f"{obs.status_context_prefix}/gate",
    }
    observed_contexts = set(obs.readback_contexts)
    missing_contexts = sorted(expected_contexts - observed_contexts)
    if missing_contexts:
        return ProbeResult(
            fact_id="U24",
            status="FAIL",
            elapsed_ms=elapsed,
            stream_names=stream_names,
            failure_code="U24_STATUS_READBACK_MISSING",
            detail=f"Git commit status readback missing context(s): {missing_contexts}",
        )

    return ProbeResult(
        fact_id="U24",
        status="PASS",
        elapsed_ms=elapsed,
        stream_names=stream_names,
        detail=(
            f"controller SA->OIDC->Git status POST & readback verified for "
            f"{sorted(expected_contexts)} with zero static PAT"
        ),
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
    except ModuleNotFoundError:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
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

    if profile == ProbeProfile.NAMESPACE_SANDBOX and not dry_run:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeResult(
            fact_id="U21",
            status="SKIPPED",
            elapsed_ms=elapsed_ms,
            stream_names=(),
            detail=EARLY_PROBE_SPEC_BY_ID["U21"].skip_reason_sandbox,
        )

    entrypoint = None
    for attr in ("run_u21_probe", "probe_u21", "run_probe"):
        candidate = getattr(mod, attr, None)
        if callable(candidate):
            entrypoint = candidate
            break

    if entrypoint is None:
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeResult(
            fact_id="U21",
            status="NOT_RUN" if dry_run else "SKIPPED",
            elapsed_ms=elapsed_ms,
            stream_names=(),
            detail=(
                "harness.probes.early.u21_gateway present without standard hook "
                "(run_u21_probe/probe_u21/run_probe); run WS2c module directly"
            ),
        )

    try:
        sig = inspect.signature(entrypoint)
        available_kwargs: dict[str, Any] = {
            "profile": profile.value,
            "dry_run": dry_run,
            "context": dict(context or {}),
        }
        call_kwargs = {k: v for k, v in available_kwargs.items() if k in sig.parameters}
        raw_result = entrypoint(**call_kwargs)
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeResult(
            fact_id="U21",
            status="FAIL",
            elapsed_ms=elapsed_ms,
            stream_names=(),
            failure_code="U21_DELEGATION_ERROR",
            detail=f"u21_gateway delegation raised {type(exc).__name__}: {exc}",
        )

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
        detail = str(raw_result.get("detail", "delegated to u21_gateway"))
        raw_elapsed = int(raw_result.get("elapsedMs", raw_result.get("elapsed_ms", elapsed_ms)))
        raw_streams = tuple(str(s) for s in (raw_result.get("streamNames") or raw_result.get("stream_names") or ()))
        fail_code = str(raw_result.get("failure_code", "U21_DELEGATION_ERROR")) if status == "FAIL" else None
        return ProbeResult(
            fact_id="U21",
            status=status,
            elapsed_ms=max(0, raw_elapsed),
            stream_names=raw_streams,
            failure_code=fail_code,
            detail=detail,
        )

    return ProbeResult(
        fact_id="U21",
        status="FAIL",
        elapsed_ms=elapsed_ms,
        stream_names=(),
        failure_code="U21_DELEGATION_ERROR",
        detail=f"u21_gateway returned unexpected type {type(raw_result).__name__}",
    )


# ---------------------------------------------------------------------------
# Subprocess and TLS/HTTPS helpers for live execution
# ---------------------------------------------------------------------------


def default_command_runner(argv: Sequence[str], timeout_seconds: int = 120) -> CommandResult:
    """Executes an external command cleanly without shell interpolation."""
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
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
    *,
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

        conn = _SNIHTTPSConnection(
            "127.0.0.1",
            local_port,
            server_hostname=server_hostname,
            context=ctx,
            timeout=timeout_seconds,
        )
        try:
            conn.request("GET", path, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return HttpResponse(status=resp.status, headers=resp_headers, body=body)
        finally:
            conn.close()


def _rewrite_kubeconfig_for_port_forward(
    kubeconfig_yaml: str,
    *,
    local_port: int,
    tls_server_name: str,
) -> str:
    doc = yaml.safe_load(kubeconfig_yaml)
    if not isinstance(doc, dict):
        raise ValueError("kubeconfig must be a mapping")
    for entry in doc.get("clusters") or []:
        if isinstance(entry, dict) and isinstance(entry.get("cluster"), dict):
            entry["cluster"]["server"] = f"https://127.0.0.1:{local_port}"
            entry["cluster"]["tls-server-name"] = tls_server_name
    return yaml.safe_dump(doc, sort_keys=False)


def _split_image_ref(ref: str) -> dict[str, str]:
    """Splits '<registry>/<repository>:<tag>@sha256:...' into vCluster chart image block."""
    if "/" not in ref:
        raise ValueError(f"image ref must include registry and repository: {ref!r}")
    registry, rest = ref.split("/", 1)
    if ":" not in rest:
        raise ValueError(f"image ref must include :tag@sha256:...: {ref!r}")
    repository, tag_and_digest = rest.split(":", 1)
    return {"registry": registry, "repository": repository, "tag": tag_and_digest}


def build_sandbox_vcluster_values(
    *,
    release_name: str,
    stream_name: str,
    namespace: str,
    replicas: int,
    ring_defaults: Mapping[str, Any] | None = None,
    enable_rewrite_hosts: bool = False,
) -> dict[str, Any]:
    """Builds pinned OSS vCluster values for namespace-sandbox empirical probes (U1-U4, U6, U7)."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    default_ring = defaults["defaultRing"]
    images = default_ring["images"]

    vc_img = _split_image_ref(str(images["vcluster"]["ref"]))
    k8s_img = _split_image_ref(str(images["kubernetes"]["ref"]))
    rw_img = _split_image_ref(str(images["rewriteHosts"]["ref"]))
    server_url = f"https://{release_name}.{namespace}.svc:443"

    rewrite_hosts_cfg: dict[str, Any]
    if enable_rewrite_hosts:
        rewrite_hosts_cfg = {
            "enabled": True,
            "initContainer": {
                "image": rw_img,
                "resources": {
                    "requests": {"cpu": "30m", "memory": "64Mi", "ephemeral-storage": "64Mi"},
                    "limits": {"cpu": "30m", "memory": "64Mi", "ephemeral-storage": "64Mi"},
                },
            },
        }
    else:
        rewrite_hosts_cfg = {"enabled": False}

    return {
        "telemetry": {"enabled": False},
        "controlPlane": {
            "advanced": {"defaultImageRegistry": ""},
            "distro": {
                "k8s": {
                    "enabled": True,
                    "version": "",
                    "image": k8s_img,
                    "apiServer": {
                        "enabled": True,
                        "extraArgs": [
                            f"--service-account-issuer=https://sa.{stream_name}.probe.example.invalid",
                            # Empirically required on vCluster 0.37.7: exportKubeConfig serviceAccount tokens
                            # carry default kubernetes.default.svc* audiences, which kube-apiserver rejects
                            # with 401 Unauthorized unless --api-audiences includes them alongside custom iss.
                            (
                                f"--api-audiences=https://sa.{stream_name}.probe.example.invalid,"
                                "https://kubernetes.default.svc.cluster.local,"
                                "https://kubernetes.default.svc,"
                                "https://kubernetes.default"
                            ),
                        ],
                    },
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "resources": {
                        "requests": {"cpu": "40m", "memory": "64Mi", "ephemeral-storage": "256Mi"},
                        "limits": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "512Mi"},
                    },
                }
            },
            "backingStore": {"database": {"embedded": {"enabled": True}}},
            # Empirically required on vCluster 0.37.7 so the exported kubeconfig URL
            # https://<release>.<namespace>.svc:443 passes strict TLS hostname verification (U6).
            "proxy": {"extraSANs": [f"{release_name}.{namespace}.svc"]},
            "coredns": {"enabled": False, "embedded": False},
            "statefulSet": {
                "image": vc_img,
                "highAvailability": {"replicas": int(replicas)},
                "persistence": {
                    "volumeClaim": {
                        "enabled": True,
                        "retentionPolicy": "Delete",
                        "size": "2Gi",
                        "accessModes": ["ReadWriteOnce"],
                    }
                },
                "security": {
                    "podSecurityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "fsGroup": 12345,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containerSecurityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                },
                "resources": {
                    "requests": {"cpu": "200m", "memory": "256Mi", "ephemeral-storage": "512Mi"},
                    "limits": {"cpu": "500m", "memory": "768Mi", "ephemeral-storage": "1Gi"},
                },
            },
        },
        "exportKubeConfig": {
            "additionalSecrets": [
                {
                    "name": f"{release_name}-access",
                    "namespace": namespace,
                    "context": release_name,
                    "server": server_url,
                },
                {
                    "name": f"{release_name}-coredns",
                    "namespace": namespace,
                    "context": f"{release_name}-coredns",
                    "server": server_url,
                    "serviceAccount": {
                        "name": "coredns",
                        "namespace": "kube-system",
                        "clusterRole": "view",
                    },
                },
            ]
        },
        "sync": {
            "toHost": {
                "pods": {
                    "enabled": True,
                    "rewriteHosts": rewrite_hosts_cfg,
                },
                "services": {"enabled": True},
                "endpoints": {"enabled": True},
                "endpointSlices": {"enabled": True},
                "persistentVolumeClaims": {"enabled": True},
                "configMaps": {"enabled": True, "all": False},
                "secrets": {"enabled": True, "all": False},
                "networkPolicies": {"enabled": False},
                "ingresses": {"enabled": False},
                "priorityClasses": {"enabled": False},
                "storageClasses": {"enabled": False},
                "persistentVolumes": {"enabled": False},
            },
            "fromHost": {
                "nodes": {"enabled": False},
                "runtimeClasses": {"enabled": False},
                "storageClasses": {"enabled": False},
                "csiDrivers": {"enabled": False},
                "csiNodes": {"enabled": False},
                "csiStorageCapacities": {"enabled": False},
            },
        },
        "networking": {"advanced": {"fallbackHostCluster": False}},
        "policies": {
            "podSecurityStandard": "",
            "resourceQuota": {"enabled": False},
            "limitRange": {"enabled": False},
            "networkPolicy": {"enabled": False},
        },
        "rbac": {
            "role": {"enabled": True},
            "clusterRole": {"enabled": False},
            "enableVolumeSnapshotRules": {"enabled": False},
        },
    }


def build_sandbox_coredns_probe_pod(
    *,
    release_name: str,
    namespace: str,
    ring_defaults: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Builds the host-side CoreDNS Pod spec matching charts/boundary/templates/coredns.yaml for U7 PSA dry-run."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    coredns_ref = str(defaults["defaultRing"]["images"]["coredns"]["ref"])
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{release_name}-coredns-u7-dryrun",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "coredns",
                "app.kubernetes.io/instance": release_name,
            },
        },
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
                    "name": "coredns",
                    "image": coredns_ref,
                    "args": ["-conf", "/etc/coredns/Corefile"],
                    "ports": [
                        {"name": "dns", "containerPort": 1053, "protocol": "UDP"},
                        {"name": "dns-tcp", "containerPort": 1053, "protocol": "TCP"},
                        {"name": "health", "containerPort": 8080, "protocol": "TCP"},
                        {"name": "ready", "containerPort": 8181, "protocol": "TCP"},
                    ],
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
                        "requests": {"cpu": "20m", "memory": "64Mi", "ephemeral-storage": "64Mi"},
                        "limits": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "128Mi"},
                    },
                    "volumeMounts": [
                        {"name": "config-volume", "mountPath": "/etc/coredns", "readOnly": True},
                        {"name": "kubeconfig", "mountPath": "/var/run/coredns/kubeconfig", "readOnly": True},
                    ],
                }
            ],
            "volumes": [
                {"name": "config-volume", "configMap": {"name": "coredns"}},
                {
                    "name": "kubeconfig",
                    "secret": {"secretName": f"{release_name}-coredns", "defaultMode": 288},
                },
            ],
        },
    }


def build_sandbox_coredns_service(
    *,
    release_name: str,
    namespace: str,
) -> dict[str, Any]:
    """Builds the host-side CoreDNS Service kube-dns-x-kube-system-x-<release> (SPEC.md §4.4 item 3)."""
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": f"kube-dns-x-kube-system-x-{release_name}",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "coredns",
                "app.kubernetes.io/instance": release_name,
            },
        },
        "spec": {
            "type": "ClusterIP",
            "selector": {
                "app.kubernetes.io/name": "coredns",
                "app.kubernetes.io/instance": release_name,
            },
            "ports": [
                {"name": "dns", "port": 53, "targetPort": 1053, "protocol": "UDP"},
                {"name": "dns-tcp", "port": 53, "targetPort": 1053, "protocol": "TCP"},
            ],
        },
    }


def _build_u3_virtual_pod(
    *,
    name: str,
    alpine_ref: str,
    extra_labels: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    labels = {"app": "ws2b-u3-probe"}
    if extra_labels:
        labels.update(extra_labels)
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "default", "labels": labels},
        "spec": {
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 5,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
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
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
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


# ---------------------------------------------------------------------------
# Live Namespace-Sandbox Executor (k3s + vCluster 0.37.7 in <namespace>)
# ---------------------------------------------------------------------------


def _want(fact_filter: set[str] | None, fact_id: str) -> bool:
    return fact_filter is None or fact_id in fact_filter


class NamespaceSandboxExecutor:
    """Runs real empirical early probes (U1, U2, U3, U4, U6, U7) inside an isolated namespace sandbox."""

    def __init__(
        self,
        *,
        namespace: str,
        kube_context: str | None = None,
        runner: CommandRunner = default_command_runner,
        timeout_seconds: int = 240,
        test_rewrite_hosts: bool = False,
        ring_defaults: Mapping[str, Any] | None = None,
    ) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace):
            raise ValueError(f"invalid sandbox namespace DNS label: {namespace!r}")
        self.namespace = namespace
        self.kube_context = kube_context
        self.runner = runner
        self.timeout_seconds = max(30, int(timeout_seconds))
        self.test_rewrite_hosts = bool(test_rewrite_hosts)
        self.ring_defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()

    def _kubectl_base(self) -> list[str]:
        cmd = ["kubectl"]
        if self.kube_context:
            cmd.extend(["--context", self.kube_context])
        return cmd

    def _vcluster_base(self) -> list[str]:
        cmd = ["vcluster"]
        if self.kube_context:
            cmd.extend(["--context", self.kube_context])
        return cmd

    def _snapshot_namespace(self) -> tuple[dict[tuple[str, str], ClusterResource], list[str]]:
        items: dict[tuple[str, str], ClusterResource] = {}
        errors: list[str] = []
        for kind, plural in SANDBOX_AUDIT_KINDS:
            res = self.runner(
                self._kubectl_base() + ["get", plural, "-n", self.namespace, "-o", "json"],
                30,
            )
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
                conditions = (pod.get("status") or {}).get("conditions") or []
                is_ready = any(
                    isinstance(c, Mapping) and c.get("type") == "Ready" and c.get("status") == "True"
                    for c in conditions
                )
                if is_ready:
                    return pod, True, ""
                phase = (pod.get("status") or {}).get("phase", "Unknown")
                last_err = f"pod {pod_name} phase={phase}, not yet Ready"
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

    def _start_port_forward(self, release_name: str) -> tuple[subprocess.Popen[str], int]:
        local_port = _find_free_local_port()
        cmd = self._kubectl_base() + [
            "port-forward",
            "-n",
            self.namespace,
            f"svc/{release_name}",
            f"{local_port}:443",
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if not _wait_for_tcp_port("127.0.0.1", local_port, timeout_seconds=20.0):
            proc.terminate()
            try:
                _, stderr_out = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_out = proc.communicate()
            raise RuntimeError(f"port-forward to svc/{release_name} failed: {stderr_out.strip()}")
        return proc, local_port

    def _stop_port_forward(self, proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    def _cleanup_sandbox(
        self,
        *,
        release_name: str,
        stream_name: str,
        pr_number: int,
        baseline: Mapping[tuple[str, str], ClusterResource],
    ) -> TeardownAuditResult:
        td_start = time.monotonic_ns()
        stages: list[str] = []

        # Stage 1: vcluster delete (never delete the sandbox namespace itself).
        self.runner(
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
        stages.append("vcluster-delete")

        # Stage 2: Explicitly purge any probe-created resources not present in baseline.
        current_after_vc, _ = self._snapshot_namespace()
        new_keys = [k for k in current_after_vc.keys() if k not in baseline]
        # Delete pods/workloads first, then PVCs/Secrets/ConfigMaps/RBAC.
        for kind, plural in SANDBOX_AUDIT_KINDS:
            names = [name for (k, name) in new_keys if k == kind]
            if not names:
                continue
            self.runner(
                self._kubectl_base()
                + ["delete", plural, *names, "-n", self.namespace, "--ignore-not-found", "--wait=true", "--timeout=60s"],
                90,
            )
        stages.append("residual-cleanup")

        # Stage 3: Wait briefly for terminating pods/PVCs to finish disappearing and scan for leaks.
        deadline = time.monotonic() + 45.0
        final_items: dict[tuple[str, str], ClusterResource] = {}
        scan_errors: list[str] = []
        while time.monotonic() < deadline:
            final_items, scan_errors = self._snapshot_namespace()
            leaked_keys = [k for k in final_items.keys() if k not in baseline]
            if not leaked_keys and not scan_errors:
                break
            time.sleep(2.0)
        stages.append("post-teardown-leak-audit")

        leaked_objs: list[LeakedObject] = []
        for key, obj in sorted(final_items.items()):
            if key not in baseline:
                leaked_objs.append(
                    LeakedObject(
                        kind=obj.kind,
                        name=obj.name,
                        namespace=obj.namespace,
                        scope="namespaced",
                        reason=f"leftover resource created during sandbox probe for {release_name}",
                    )
                )

        elapsed_ms = int((time.monotonic_ns() - td_start) // 1_000_000)
        ok = len(leaked_objs) == 0 and len(scan_errors) == 0
        return TeardownAuditResult(
            ok=ok,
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
        """Executes sandbox-feasible early probes live and cleans up unconditionally."""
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
                [
                    ProbeResult(
                        fact_id="U1",
                        status="FAIL",
                        elapsed_ms=0,
                        stream_names=(stream_name,),
                        failure_code="U1_NOT_READY",
                        detail=f"failed to snapshot sandbox namespace {self.namespace}: {'; '.join(baseline_errors)}",
                    )
                ],
                td,
                (stream_name,),
            )

        results_by_id: dict[str, ProbeResult] = {}
        pf_proc: subprocess.Popen[str] | None = None
        psa_warnings: list[str] = []
        cp_pod_json: dict[str, Any] = {}
        access_kc_yaml: str | None = None
        coredns_kc_yaml: str | None = None
        rewrite_hosts_init_container: Mapping[str, Any] | None = None

        values_awake = build_sandbox_vcluster_values(
            release_name=release_name,
            stream_name=stream_name,
            namespace=self.namespace,
            replicas=1,
            ring_defaults=self.ring_defaults,
            enable_rewrite_hosts=self.test_rewrite_hosts,
        )
        values_sleep = build_sandbox_vcluster_values(
            release_name=release_name,
            stream_name=stream_name,
            namespace=self.namespace,
            replicas=0,
            ring_defaults=self.ring_defaults,
            enable_rewrite_hosts=self.test_rewrite_hosts,
        )

        try:
            with tempfile.TemporaryDirectory(prefix="ws2b-sandbox-") as tmpdir:
                tmp = Path(tmpdir)
                awake_file = tmp / "values-awake.yaml"
                sleep_file = tmp / "values-sleep.yaml"
                awake_file.write_text(yaml.safe_dump(values_awake, sort_keys=False), encoding="utf-8")
                sleep_file.write_text(yaml.safe_dump(values_sleep, sort_keys=False), encoding="utf-8")

                # --- U1: Boot pinned OSS vCluster ---
                u1_start = time.monotonic_ns()
                ver_res = self.runner(self._vcluster_base() + ["--version"], 20)
                cli_version = ver_res.stdout.strip() or pinned_chart_ver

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
                    logs_res = self.runner(
                        self._kubectl_base() + ["logs", cp_pod_name, "-n", self.namespace, "--tail=200"],
                        30,
                    )
                    cp_logs = logs_res.stdout + "\n" + logs_res.stderr
                else:
                    cp_logs = create_res.stderr + "\n" + create_res.stdout

                u1_elapsed = int((time.monotonic_ns() - u1_start) // 1_000_000)
                results_by_id["U1"] = evaluate_u1(
                    U1Observation(
                        vcluster_version=cli_version,
                        values=values_awake,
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
                    # Start port-forward for U6, U4, U3.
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
                    access_kc_file = tmp / "access.kubeconfig"
                    coredns_kc_file = tmp / "coredns.kubeconfig"

                    u6_error = ""
                    if access_kc_yaml:
                        access_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(
                                access_kc_yaml, local_port=local_port, tls_server_name=sni_host
                            ),
                            encoding="utf-8",
                        )
                        access_kc_file.chmod(0o600)
                        ns_res = self.runner(
                            ["kubectl", "--kubeconfig", str(access_kc_file), "get", "namespaces", "-o", "json"],
                            30,
                        )
                        access_can_list_ns = ns_res.returncode == 0
                        if not access_can_list_ns:
                            u6_error = (ns_res.stderr or ns_res.stdout).strip()[:300]
                        crb_res = self.runner(
                            ["kubectl", "--kubeconfig", str(access_kc_file), "get", "clusterrolebindings", "-o", "json"],
                            30,
                        )
                        if crb_res.returncode == 0:
                            try:
                                crb_list = json.loads(crb_res.stdout).get("items") or []
                                for crb in crb_list:
                                    subjects = crb.get("subjects") or []
                                    if any(
                                        s.get("kind") == "ServiceAccount"
                                        and s.get("name") == "coredns"
                                        and s.get("namespace") == "kube-system"
                                        for s in subjects
                                        if isinstance(s, Mapping)
                                    ):
                                        dns_bound_role = str((crb.get("roleRef") or {}).get("name", ""))
                                        break
                            except json.JSONDecodeError:
                                dns_bound_role = None

                    if coredns_kc_yaml:
                        coredns_kc_file.write_text(
                            _rewrite_kubeconfig_for_port_forward(
                                coredns_kc_yaml, local_port=local_port, tls_server_name=sni_host
                            ),
                            encoding="utf-8",
                        )
                        coredns_kc_file.chmod(0o600)

                        def _can_i(verb: str, resource: str) -> tuple[bool, str]:
                            r = self.runner(
                                [
                                    "kubectl",
                                    "--kubeconfig",
                                    str(coredns_kc_file),
                                    "auth",
                                    "can-i",
                                    verb,
                                    resource,
                                    "--all-namespaces",
                                ],
                                20,
                            )
                            lines = [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
                            ok = bool(lines) and lines[-1] == "yes"
                            diag = f"{verb} {resource}: rc={r.returncode} out={r.stdout.strip()!r} err={r.stderr.strip()[:120]!r}"
                            return ok, diag

                        dns_can_list_svc, d1 = _can_i("list", "services")
                        dns_can_list_ep, d2 = _can_i("list", "endpoints")
                        dns_can_create_pods, _ = _can_i("create", "pods")
                        dns_can_get_secrets, _ = _can_i("get", "secrets")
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
                    u4_start = time.monotonic_ns()
                    accept_hdr = "application/jwk-set+json, application/json;q=0.9"
                    jwks_status = 0
                    jwks_payload: Mapping[str, Any] | None = None
                    u4_error = ""
                    if access_kc_yaml:
                        try:
                            http_resp = https_get_over_kubeconfig(
                                kubeconfig_yaml=access_kc_yaml,
                                local_port=local_port,
                                server_hostname=sni_host,
                                path="/openid/v1/jwks",
                                headers={"Accept": accept_hdr},
                            )
                            jwks_status = http_resp.status
                            if http_resp.status == 200:
                                parsed_jwks = json.loads(http_resp.body)
                                if isinstance(parsed_jwks, Mapping):
                                    jwks_payload = parsed_jwks
                            else:
                                u4_error = http_resp.body.strip()[:200]
                        except Exception as exc:  # noqa: BLE001
                            jwks_status = 0
                            jwks_payload = None
                            u4_error = f"{type(exc).__name__}: {exc}"
                    u4_elapsed = int((time.monotonic_ns() - u4_start) // 1_000_000)
                    results_by_id["U4"] = evaluate_u4(
                        U4Observation(
                            http_status=jwks_status,
                            accept_header_sent=accept_hdr,
                            jwks_payload=jwks_payload,
                            read_signing_key_secret=False,
                            elapsed_ms=u4_elapsed,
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
                            # With controlPlane.coredns.enabled=false, vCluster's pod syncer looks up
                            # kube-dns-x-kube-system-x-<release> in the host namespace for pod DNS IP.
                            dns_svc_file = tmp / "coredns-svc.yaml"
                            dns_svc_file.write_text(
                                yaml.safe_dump(
                                    build_sandbox_coredns_service(
                                        release_name=release_name, namespace=self.namespace
                                    ),
                                    sort_keys=False,
                                ),
                                encoding="utf-8",
                            )
                            self.runner(
                                self._kubectl_base() + ["apply", "-n", self.namespace, "-f", str(dns_svc_file)],
                                30,
                            )

                            normal_pod_file = tmp / "u3-normal.yaml"
                            spoof_pod_file = tmp / "u3-spoof.yaml"
                            normal_pod_file.write_text(
                                yaml.safe_dump(_build_u3_virtual_pod(name="u3-normal", alpine_ref=alpine_ref)),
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
                            self.runner(
                                ["kubectl", "--kubeconfig", str(access_kc_file), "apply", "-f", str(normal_pod_file)],
                                30,
                            )
                            self.runner(
                                ["kubectl", "--kubeconfig", str(access_kc_file), "apply", "-f", str(spoof_pod_file)],
                                30,
                            )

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

                            # Attempt post-creation label tampering as virtual admin.
                            self.runner(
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
                            time.sleep(2.5)
                            s_pod_after, _ = self._get_json("get", "pod", spoof_host_name, "-n", self.namespace)
                            if s_pod_after is not None:
                                raw_lbls = (s_pod_after.get("metadata") or {}).get("labels") or {}
                                tampered_host_labels = {str(k): str(v) for k, v in raw_lbls.items()}

                            # Inspect rewriteHosts initContainer injected onto synced pod if enabled
                            # (virtual u3-normal declares no initContainers, so any initContainer on the
                            # synced host pod was injected by vCluster rewriteHosts).
                            if self.test_rewrite_hosts and synced_normal_host_pod:
                                synced_inits = (synced_normal_host_pod.get("spec") or {}).get("initContainers") or []
                                for ic in synced_inits:
                                    if isinstance(ic, Mapping):
                                        rewrite_hosts_init_container = ic
                                        break

                            # Clean up virtual workload pods before sleep/wake test.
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

                        u3_elapsed = int((time.monotonic_ns() - u3_start) // 1_000_000)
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
                            elapsed_ms=u3_elapsed,
                        )

                    # --- U7: Restricted PSS audit on live control plane + server-side dry-run CoreDNS ---
                    if _want(fact_filter, "U7"):
                        u7_start = time.monotonic_ns()
                        coredns_pod = build_sandbox_coredns_probe_pod(
                            release_name=release_name,
                            namespace=self.namespace,
                            ring_defaults=self.ring_defaults,
                        )
                        coredns_file = tmp / "coredns-u7-dryrun.yaml"
                        coredns_file.write_text(yaml.safe_dump(coredns_pod, sort_keys=False), encoding="utf-8")
                        dry_res = self.runner(
                            self._kubectl_base()
                            + ["apply", "--dry-run=server", "-n", self.namespace, "-f", str(coredns_file)],
                            30,
                        )
                        for line in (dry_res.stderr + "\n" + dry_res.stdout).splitlines():
                            if "podsecurity" in line.lower() and "warning" in line.lower():
                                psa_warnings.append(line.strip())
                        u7_elapsed = int((time.monotonic_ns() - u7_start) // 1_000_000)
                        results_by_id["U7"] = evaluate_u7(
                            U7Observation(
                                control_plane_pod=cp_pod_json,
                                coredns_pod=coredns_pod,
                                rewrite_hosts_enabled=self.test_rewrite_hosts,
                                rewrite_hosts_init_container=rewrite_hosts_init_container,
                                api_server_psa_warnings=tuple(psa_warnings),
                                elapsed_ms=u7_elapsed,
                                stream_name=stream_name,
                            )
                        )

                    # Stop port-forward before U2 sleep/wake.
                    self._stop_port_forward(pf_proc)
                    pf_proc = None

                    # --- U2: Sleep (replicas=0) & Wake (replicas=1) ---
                    if _want(fact_filter, "U2"):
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
                        pvc_preserved = False
                        if scale_down_ok:
                            pod_gone = self._wait_for_pod_absent(cp_pod_name, 90)
                            sts_obj, _ = self._get_json("get", "statefulset", release_name, "-n", self.namespace)
                            if sts_obj is not None:
                                sleep_spec_replicas = int((sts_obj.get("spec") or {}).get("replicas", -1))
                                sleep_ready_pods = int((sts_obj.get("status") or {}).get("readyReplicas") or 0)
                            if not pod_gone and sleep_ready_pods == 0:
                                sleep_ready_pods = 1
                            pvc_obj, _ = self._get_json("get", "pvc", f"data-{cp_pod_name}", "-n", self.namespace)
                            pvc_preserved = (
                                pvc_obj is not None and (pvc_obj.get("status") or {}).get("phase") == "Bound"
                            )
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
                        if scale_up_ok:
                            _, woken_ok, _ = self._wait_for_pod_ready(cp_pod_name, self.timeout_seconds)
                            if woken_ok:
                                sts_after, _ = self._get_json("get", "statefulset", release_name, "-n", self.namespace)
                                woken_ready_pods = int((sts_after or {}).get("status", {}).get("readyReplicas") or 0)
                                if access_kc_yaml:
                                    try:
                                        pf_proc, wake_port = self._start_port_forward(release_name)
                                        resp = https_get_over_kubeconfig(
                                            kubeconfig_yaml=access_kc_yaml,
                                            local_port=wake_port,
                                            server_hostname=sni_host,
                                            path="/readyz",
                                            headers={"Accept": "text/plain"},
                                        )
                                        api_reachable_after_wake = resp.status == 200
                                    except Exception:  # noqa: BLE001
                                        api_reachable_after_wake = False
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
                                pvc_preserved=pvc_preserved,
                                stream_name=stream_name,
                            )
                        )
                else:
                    # U1 failed to boot; mark dependent live sandbox checks FAIL cleanly.
                    for dep_id, code in (
                        ("U2", "U2_SCALE_ZERO_REJECTED"),
                        ("U3", "U3_MISSING_OR_WRONG_MARKER_LABEL"),
                        ("U4", "U4_JWKS_HTTP_ERROR"),
                        ("U6", "U6_SECRET_MISSING_OR_INVALID"),
                        ("U7", "U7_CONTROL_PLANE_PSS_VIOLATION"),
                    ):
                        results_by_id[dep_id] = ProbeResult(
                            fact_id=dep_id,
                            status="FAIL",
                            elapsed_ms=0,
                            stream_names=(stream_name,),
                            failure_code=code,
                            detail=f"skipped live check because U1 control plane failed to start: {results_by_id['U1'].detail}",
                        )
        finally:
            self._stop_port_forward(pf_proc)
            teardown_audit = self._cleanup_sandbox(
                release_name=release_name,
                stream_name=stream_name,
                pr_number=pr_number,
                baseline=baseline,
            )

        # Build complete ordered fact list across all early-probe specs.
        ordered_results: list[ProbeResult] = []
        for spec in EARLY_PROBE_SPECS:
            if fact_filter is not None and spec.fact_id not in fact_filter:
                continue
            if spec.fact_id == "U21":
                if not include_u21:
                    continue
                ordered_results.append(
                    run_u21_optional_hook(
                        profile=ProbeProfile.NAMESPACE_SANDBOX,
                        dry_run=False,
                        context={"namespace": self.namespace, "stream_name": stream_name},
                    )
                )
            elif spec.fact_id in results_by_id:
                ordered_results.append(results_by_id[spec.fact_id])
            else:
                ordered_results.append(
                    ProbeResult(
                        fact_id=spec.fact_id,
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


def _extract_cert_info(cert: Mapping[str, Any] | None) -> tuple[tuple[str, ...], str]:
    if not isinstance(cert, Mapping):
        return (), ""
    sans: list[str] = []
    for entry in cert.get("subjectAltName") or ():
        if isinstance(entry, tuple) and len(entry) == 2 and entry[0] == "DNS":
            sans.append(str(entry[1]))
    issuer_cn = ""
    for rdn in cert.get("issuer") or ():
        for pair in rdn:
            if isinstance(pair, tuple) and len(pair) == 2 and pair[0] == "commonName":
                issuer_cn = str(pair[1])
    return tuple(sans), issuer_cn


def default_http_requester(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: str | None = None,
) -> HttpResponse:
    """Executes an HTTPS probe request using strict system TLS verification and peer cert capture."""
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme != "https" or not parsed.hostname:
        return HttpResponse(status=0, headers={}, body=f"unsupported probe URL: {url!r}")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=20, context=ctx)
    try:
        conn.connect()
        peer_cert = conn.sock.getpeercert() if isinstance(conn.sock, ssl.SSLSocket) else None
        sans, issuer_cn = _extract_cert_info(peer_cert)
        conn.request(method.upper(), path, body=body, headers=dict(headers))
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return HttpResponse(
            status=int(resp.status),
            headers=resp_headers,
            body=resp_body,
            peer_cert_sans=sans,
            peer_cert_issuer_cn=issuer_cn,
        )
    except OSError as exc:
        return HttpResponse(status=0, headers={}, body=str(exc))
    finally:
        conn.close()


class DevHostExecutor:
    """Executes full early-probe suite (U1-U11, U19-U24) against an approved standing dev host.

    Must ONLY be invoked after explicit owner approval (`--confirm-dev-host`).
    """

    def __init__(
        self,
        *,
        installation_doc: Mapping[str, Any],
        stream_name: str,
        secondary_stream_name: str | None = None,
        kube_context: str | None = None,
        runner: CommandRunner = default_command_runner,
        http_requester: HttpRequester = default_http_requester,
        ring_defaults: Mapping[str, Any] | None = None,
    ) -> None:
        inst = installation_doc.get("installation")
        if not isinstance(inst, Mapping):
            raise ValueError("installation_doc must contain an 'installation' mapping")
        self.installation = inst
        self.stream_name = stream_name
        self.secondary_stream_name = secondary_stream_name or f"{stream_name}-peer"
        self.namespace = f"stream-{stream_name}"
        self.release_name = f"vc-{stream_name}"
        self.kube_context = kube_context
        self.runner = runner
        self.http_requester = http_requester
        self.ring_defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()

    def _kubectl(self, *args: str, timeout: int = 30) -> CommandResult:
        cmd = ["kubectl"]
        if self.kube_context:
            cmd.extend(["--context", self.kube_context])
        cmd.extend(args)
        return self.runner(cmd, timeout)

    def _kubectl_json(self, *args: str, timeout: int = 30) -> dict[str, Any] | None:
        res = self._kubectl(*args, "-o", "json", timeout=timeout)
        if res.returncode != 0:
            return None
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None

    def probe_u11_live(self) -> ProbeResult:
        """Inspects live Argo CD ApplicationSet and generated multi-source Application."""
        start_ns = time.monotonic_ns()
        delivery_ns = str((self.installation.get("delivery") or {}).get("namespace", ""))
        inst_name = str(self.installation.get("name", ""))
        appset_list = self._kubectl_json("get", "applicationsets.argoproj.io", "-n", delivery_ns)
        appset: Mapping[str, Any] = {}
        if appset_list and isinstance(appset_list.get("items"), list) and appset_list["items"]:
            appset = appset_list["items"][0]
        app_obj = (
            self._kubectl_json("get", "applications.argoproj.io", self.namespace, "-n", delivery_ns)
            or {}
        )
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return evaluate_u11(
            U11Observation(
                applicationset_manifest=appset,
                rendered_application=app_obj,
                expected_stream_name=self.stream_name,
                expected_installation_name=inst_name,
                elapsed_ms=elapsed_ms,
            )
        )

    def probe_u20_live(self) -> ProbeResult:
        """Inspects syncer minimal ClusterRole, denies StorageClass/Node/Secret reads, verifies PVC bind."""
        start_ns = time.monotonic_ns()
        cr = self._kubectl_json("get", "clusterrole", f"vc-{self.release_name}-x-{self.namespace}")
        if cr is None:
            cr = self._kubectl_json("get", "clusterrole", self.release_name) or {}

        syncer_sa = f"system:serviceaccount:{self.namespace}:{self.release_name}"

        def _can_read(resource: str) -> bool:
            r = self._kubectl("auth", "can-i", "get", resource, "--all-namespaces", "--as", syncer_sa)
            lines = [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
            return bool(lines) and lines[-1] == "yes"

        sc_name = str((self.installation.get("storage") or {}).get("controlPlaneClass", ""))
        pvc_list = self._kubectl_json("get", "pvc", "-n", self.namespace) or {}
        pvc_bound = any(
            isinstance(item, Mapping)
            and (item.get("spec") or {}).get("storageClassName") == sc_name
            and (item.get("status") or {}).get("phase") == "Bound"
            for item in (pvc_list.get("items") or [])
        )
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return evaluate_u20(
            U20Observation(
                cluster_role=cr,
                syncer_can_read_storageclasses=_can_read("storageclasses.storage.k8s.io"),
                syncer_can_read_nodes=_can_read("nodes"),
                syncer_can_read_secrets_clusterwide=_can_read("secrets"),
                pvc_storage_class_name=sc_name,
                pvc_bound=pvc_bound,
                elapsed_ms=elapsed_ms,
                stream_name=self.stream_name,
            )
        )

    def probe_u22_live(self, *, valid_oidc_token: str = "") -> ProbeResult:
        """Inspects TLSRoute passthrough and verifies OIDC bearer token preservation at entry domain."""
        start_ns = time.monotonic_ns()
        entry_domain = str((self.installation.get("entry") or {}).get("domain", ""))
        expected_host = f"{self.stream_name}.{entry_domain}"
        route = self._kubectl_json("get", "tlsroutes.gateway.networking.k8s.io", self.release_name, "-n", self.namespace) or {}
        url = f"https://{expected_host}/version"
        valid_resp = self.http_requester(
            "GET",
            url,
            {"Authorization": f"Bearer {valid_oidc_token}", "Accept": "application/json"} if valid_oidc_token else {"Accept": "application/json"},
            None,
        )
        invalid_resp = self.http_requester(
            "GET",
            url,
            {"Authorization": "Bearer invalid-probe-token", "Accept": "application/json"},
            None,
        )
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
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
        return evaluate_u22(
            U22Observation(
                expected_hostname=expected_host,
                tlsroute_manifest=route,
                tls_passthrough_verified=passthrough_ok,
                oidc_bearer_token_accepted=valid_resp.status == 200,
                invalid_oidc_token_rejected=invalid_resp.status in (401, 403),
                elapsed_ms=elapsed_ms,
                stream_name=self.stream_name,
            )
        )

    def execute_with_observations(
        self,
        observations: Mapping[str, Any],
        *,
        selected_facts: Sequence[str] | None = None,
        include_u21: bool = True,
    ) -> list[ProbeResult]:
        """Evaluates dev-host observations mapping through the canonical WS2b evaluators."""
        return evaluate_observations_mapping(
            observations,
            selected_facts=selected_facts,
            include_u21=include_u21,
            ring_defaults=self.ring_defaults,
        )

    def probe_u8_live(self) -> ProbeResult:
        """Inspects NetworkPolicies, CiliumNetworkPolicy L7 DNS rules, and synced pod SA token posture."""
        start_ns = time.monotonic_ns()
        cni_kind = str((self.installation.get("host") or {}).get("cniPolicyKind", ""))
        nps = self._kubectl_json("get", "networkpolicies.networking.k8s.io", "-n", self.namespace) or {}
        np_items = [i for i in (nps.get("items") or []) if isinstance(i, Mapping)]
        default_deny = any(
            (i.get("metadata") or {}).get("name") == "default-deny-all"
            for i in np_items
        )
        host_dns_port = int(((self.installation.get("host") or {}).get("dns") or {}).get("port", 53))
        std_netpol_allows_cp_dns = False
        for np in np_items:
            spec = np.get("spec") or {}
            pod_sel = (spec.get("podSelector") or {}).get("matchLabels") or {}
            if pod_sel.get("app") == "vcluster" and pod_sel.get("release") == self.release_name:
                for rule in spec.get("egress") or []:
                    for port_entry in (rule.get("ports") or []) if isinstance(rule, Mapping) else []:
                        if isinstance(port_entry, Mapping) and port_entry.get("port") == host_dns_port:
                            std_netpol_allows_cp_dns = True

        cnps = self._kubectl_json("get", "ciliumnetworkpolicies.cilium.io", "-n", self.namespace) or {}
        cnp_items = [i for i in (cnps.get("items") or []) if isinstance(i, Mapping)]
        cni_dns_present = any(
            "matchName" in json.dumps(item) and "dns" in json.dumps(item).lower()
            for item in cnp_items
        )

        # Inspect live synced workload pods for host SA token suppression.
        pods = self._kubectl_json(
            "get", "pods", "-n", self.namespace, "-l", f"{VCLUSTER_MARKER_LABEL}={self.release_name}"
        ) or {}
        synced_items = [p for p in (pods.get("items") or []) if isinstance(p, Mapping)]
        automount_false: bool | None = (
            all((p.get("spec") or {}).get("automountServiceAccountToken") is False for p in synced_items)
            if synced_items
            else None
        )

        # Execute live egress probes only if both control-plane and a synced workload pod exist.
        cp_pod = f"{self.release_name}-0"
        workload_pod = str((synced_items[0].get("metadata") or {}).get("name", "")) if synced_items else ""

        def _exec_ok(pod_name: str, sh_cmd: str) -> bool:
            if not pod_name:
                return False
            res = self._kubectl("exec", pod_name, "-n", self.namespace, "--", "sh", "-c", sh_cmd, timeout=15)
            return res.returncode == 0

        issuer_host = str((self.installation.get("identity") or {}).get("issuer", ""))
        issuer_host = issuer_host.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        api_port = int((self.installation.get("host") or {}).get("apiServerPort") or 443)
        cp_api_ok = _exec_ok(
            cp_pod,
            f"nc -z -w 2 kubernetes.default.svc {api_port} >/dev/null 2>&1",
        )
        cp_issuer_dns_ok = bool(issuer_host) and _exec_ok(
            cp_pod, f"getent hosts {shlex.quote(issuer_host)} >/dev/null 2>&1"
        )
        cp_ext_dns_blocked = bool(cp_pod) and not _exec_ok(
            cp_pod, "getent hosts unpermitted-probe.example.invalid >/dev/null 2>&1"
        )
        wl_api_blocked = bool(workload_pod) and not _exec_ok(
            workload_pod, f"nc -z -w 2 kubernetes.default.svc {api_port} >/dev/null 2>&1"
        )
        wl_dns_blocked = bool(workload_pod) and not _exec_ok(
            workload_pod, f"nc -z -w 2 kube-dns.kube-system.svc {host_dns_port} >/dev/null 2>&1"
        )
        id_svc = str((self.installation.get("identity") or {}).get("service", ""))
        id_port = int((self.installation.get("identity") or {}).get("port", 8443))
        id_fqdn = f"{id_svc.split('/')[1]}.{id_svc.split('/')[0]}.svc" if "/" in id_svc else ""
        wl_id_blocked = bool(workload_pod and id_fqdn) and not _exec_ok(
            workload_pod, f"nc -z -w 2 {shlex.quote(id_fqdn)} {id_port} >/dev/null 2>&1"
        )
        wl_has_host_token = (
            True
            if not workload_pod
            else _exec_ok(
                workload_pod,
                "grep -q 'kubernetes.default.svc' /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null",
            )
        )

        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return evaluate_u8(
            U8Observation(
                cni_policy_kind=cni_kind,
                default_deny_present=default_deny,
                cni_dns_policy_present=cni_dns_present,
                std_netpol_allows_cp_host_dns=std_netpol_allows_cp_dns,
                cp_api_server_egress_ok=cp_api_ok,
                cp_identity_issuer_dns_ok=cp_issuer_dns_ok,
                cp_identity_service_matches_pods=cp_issuer_dns_ok and cni_dns_present,
                cp_arbitrary_external_dns_blocked=cp_ext_dns_blocked,
                workload_host_api_blocked=wl_api_blocked,
                workload_host_dns_blocked=wl_dns_blocked,
                workload_identity_service_blocked=wl_id_blocked,
                synced_pod_automount_sa_token=automount_false,
                synced_pod_host_sa_token_present=wl_has_host_token,
                elapsed_ms=elapsed_ms,
                stream_name=self.stream_name,
            )
        )

    def execute_live(
        self,
        *,
        selected_facts: Sequence[str] | None = None,
        include_u21: bool = True,
        valid_oidc_token: str = "",
    ) -> list[ProbeResult]:
        """Executes live dev-host probe checks fail-closed against an approved standing dev host."""
        fact_filter = set(selected_facts) if selected_facts is not None else None
        live_handlers: dict[str, Callable[[], ProbeResult]] = {
            "U8": self.probe_u8_live,
            "U11": self.probe_u11_live,
            "U20": self.probe_u20_live,
            "U22": lambda: self.probe_u22_live(valid_oidc_token=valid_oidc_token),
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
                            },
                        )
                    )
                continue
            handler = live_handlers.get(fid)
            if handler is not None:
                results.append(handler())
            else:
                results.append(
                    ProbeResult(
                        fact_id=fid,
                        status="NOT_RUN",
                        elapsed_ms=0,
                        stream_names=(self.stream_name,),
                        detail=(
                            f"live {fid} requires full dev-host workload harness execution "
                            "or --observations-json transcript"
                        ),
                    )
                )
        return results


def evaluate_observations_mapping(
    observations: Mapping[str, Any],
    *,
    selected_facts: Sequence[str] | None = None,
    include_u21: bool = True,
    ring_defaults: Mapping[str, Any] | None = None,
) -> list[ProbeResult]:
    """Evaluates a structured mapping of U* observation objects or dicts into ProbeResults."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    fact_filter = set(selected_facts) if selected_facts is not None else None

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
                results.append(
                    run_u21_optional_hook(
                        profile=ProbeProfile.DEV_HOST,
                        dry_run=False,
                        context=observations.get("U21") if isinstance(observations.get("U21"), Mapping) else None,
                    )
                )
            continue

        obs_raw = observations.get(fid)
        if obs_raw is None:
            results.append(
                ProbeResult(
                    fact_id=fid,
                    status="NOT_RUN",
                    elapsed_ms=0,
                    stream_names=(),
                    detail=f"no observation recorded for {fid} ({spec.title})",
                )
            )
            continue

        obs_cls, evaluator = dispatch[fid]
        start_ns = time.monotonic_ns()
        if isinstance(obs_raw, obs_cls):
            res = evaluator(obs_raw)
        elif isinstance(obs_raw, Mapping):
            res = evaluator(obs_cls(**obs_raw))
        else:
            raise TypeError(f"observation for {fid} must be {obs_cls.__name__} or Mapping, got {type(obs_raw).__name__}")
        eval_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        if res.elapsed_ms == 0 and eval_ms > 0:
            res = ProbeResult(
                fact_id=res.fact_id,
                status=res.status,
                elapsed_ms=eval_ms,
                stream_names=res.stream_names,
                failure_code=res.failure_code,
                detail=res.detail,
                metrics=res.metrics,
            )
        results.append(res)

    return results


def build_dry_run_results(
    *,
    profile: ProbeProfile,
    selected_facts: Sequence[str] | None = None,
    include_u21: bool = True,
    ring_defaults: Mapping[str, Any] | None = None,
) -> list[ProbeResult]:
    """Produces deterministic offline dry-run entries after verifying pinned ring OSS defaults."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    fact_filter = set(selected_facts) if selected_facts is not None else None
    results: list[ProbeResult] = []

    # Validate default sandbox values against W32 ossCompliance during dry-run.
    sample_values = build_sandbox_vcluster_values(
        release_name="vc-dryrun",
        stream_name="dryrun",
        namespace="sandbox-dryrun",
        replicas=1,
        ring_defaults=defaults,
    )
    oss_violations = check_oss_compliance(sample_values, defaults)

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
            results.append(
                ProbeResult(
                    fact_id="U1",
                    status="FAIL",
                    elapsed_ms=0,
                    stream_names=(),
                    failure_code=code,
                    detail=f"dry-run OSS compliance check failed: {msg}",
                )
            )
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
    "CommandResult",
    "CommandRunner",
    "DevHostExecutor",
    "EARLY_PROBE_SPECS",
    "EARLY_PROBE_SPEC_BY_ID",
    "HttpResponse",
    "HttpRequester",
    "NamespaceSandboxExecutor",
    "PRIVATE_JWK_FIELDS",
    "ProbeProfile",
    "ProbeResult",
    "ProbeScope",
    "ProbeSpec",
    "RING_DEFAULTS_PATH",
    "SANDBOX_FEASIBLE_FACT_IDS",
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
    "WS2B_OWNED_FACT_IDS",
    "audit_container_restricted_pss",
    "audit_pod_restricted_pss",
    "build_dry_run_results",
    "build_sandbox_coredns_probe_pod",
    "build_sandbox_vcluster_values",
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
    "load_ring_defaults",
    "parse_kubeconfig_server",
    "parse_semver",
    "run_u21_optional_hook",
]
