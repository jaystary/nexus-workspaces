# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Cluster-grade Kubernetes warm-pool backend: broker-owned per-pod Secret provisioning,
sidecar-isolated SPIFFE SVID delivery (`spiffe-helper` + `gateway-bridge` UID 65533),
persistent per-user RWO `/work` PVC lifecycle with readiness/detach polling, optimistic
resourceVersion claiming, strict restricted-PSS audit, and live WS PTY/exec/9p proxying.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from dataclasses import dataclass, field
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
from typing import Any, Awaitable, Callable, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener, urlopen

def _is_missing_desktop_package(exc: ImportError, package: str | None = None) -> bool:
    if not isinstance(exc, ModuleNotFoundError):
        return False
    allowed = {"desktop"}
    if package:
        allowed.add(f"{package}.desktop")
    return exc.name in allowed


try:
    from backends import ClientAttachment, DEFAULT_COLS, DEFAULT_ROWS, RuntimeBackend, SlotHandle
    from session_agent import AGENT_DEFAULT_PORT, compute_agent_signature
    from ws_protocol import AsyncWebSocketClient, OP_BINARY, WebSocketClosed, WebSocketError
except ImportError:
    from .backends import ClientAttachment, DEFAULT_COLS, DEFAULT_ROWS, RuntimeBackend, SlotHandle
    from .session_agent import AGENT_DEFAULT_PORT, compute_agent_signature
    from .ws_protocol import AsyncWebSocketClient, OP_BINARY, WebSocketClosed, WebSocketError

_DESKTOP_AVAILABLE = False
DEFAULT_CONTROL_PORT = 18081
DEFAULT_LOOPBACK_PORT = 18080
compute_gateway_control_signature: Any = None
normalize_declared_git_host: Any = None
UserWorkPvcManager: Any = None
WorkVolumeActionResult: Any = Any
build_work_volume_pod_patch: Any = None
parse_work_volume_size_bytes: Any = None

_desktop_import_mode: str | None = None
try:
    import desktop as _desktop_pkg  # noqa: F401

    _desktop_import_mode = "abs"
except ImportError as _desktop_err:
    if __package__:
        try:
            from . import desktop as _desktop_pkg  # noqa: F401

            _desktop_import_mode = "rel"
        except ImportError as _rel_desktop_err:
            if not _is_missing_desktop_package(_rel_desktop_err, __package__):
                raise
    elif not _is_missing_desktop_package(_desktop_err):
        raise

if _desktop_import_mode == "abs":
    from desktop.gateway_bridge import (
        DEFAULT_CONTROL_PORT,
        DEFAULT_LOOPBACK_PORT,
        compute_gateway_control_signature,
    )
    from desktop.git_credential import normalize_declared_git_host
    from desktop.pvc_manager import (
        UserWorkPvcManager,
        WorkVolumeActionResult,
        build_work_volume_pod_patch,
        parse_work_volume_size_bytes,
    )

    _DESKTOP_AVAILABLE = True
elif _desktop_import_mode == "rel":
    from .desktop.gateway_bridge import (
        DEFAULT_CONTROL_PORT,
        DEFAULT_LOOPBACK_PORT,
        compute_gateway_control_signature,
    )
    from .desktop.git_credential import normalize_declared_git_host
    from .desktop.pvc_manager import (
        UserWorkPvcManager,
        WorkVolumeActionResult,
        build_work_volume_pod_patch,
        parse_work_volume_size_bytes,
    )

    _DESKTOP_AVAILABLE = True

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
WORK_DIR_RE = re.compile(r"^/work(?:/[a-z0-9][a-z0-9._-]*)*$")
DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
AGENT_SECRET_MOUNT_DIR = "/var/run/nexus-agent"
AGENT_SECRET_FILE = f"{AGENT_SECRET_MOUNT_DIR}/secret"
GATEWAY_SECRET_MOUNT_DIR = "/var/run/nexus-gateway"
GATEWAY_SECRET_FILE = f"{GATEWAY_SECRET_MOUNT_DIR}/secret"
SPIFFE_WORKLOAD_SOCKET_DIR = "/spiffe-workload-api"
SPIFFE_HELPER_CONFIG_DIR = "/etc/spiffe-helper"
SPIFFE_HELPER_CONFIGMAP_NAME = "terminal-spiffe-helper"
DEFAULT_SPIFFE_MOUNT_DIR = "/var/run/spiffe"
GATEWAY_SIDECAR_UID = 65533
DEFAULT_ACTIVE_DEADLINE_SECONDS = 28800
ALLOWED_CODEX_MODES: frozenset[str] = frozenset({"pod", "tab"})
ALLOWED_WORK_VOLUME_MODES: frozenset[str] = frozenset({"ephemeral", "persistent-per-user"})
SPIFFE_HELPER_CONTAINERS: frozenset[str] = frozenset({"spiffe-svid-init", "spiffe-svid"})


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _is_valid_digest_pinned_image(image: str) -> bool:
    return bool(
        image
        and DIGEST_PIN_RE.search(image)
        and not image.endswith("@sha256:" + ("0" * 64))
    )


@dataclass(frozen=True)
class SessionPodConfig:
    """Single-source-of-truth Pod template parameters loaded from ConfigMap/terminal-broker-config."""

    image: str
    image_pull_policy: str = "IfNotPresent"
    agent_port: int = AGENT_DEFAULT_PORT
    service_account_name: str = "terminal-session"
    runtime_class_name: str = ""
    task_label: str = ""
    termination_grace_period_seconds: int = 15
    active_deadline_seconds: int = DEFAULT_ACTIVE_DEADLINE_SECONDS
    scratch_size_limit: str = "512Mi"
    work_dir: str = ""
    codex_mode: str = "pod"
    gateway_url: str = ""
    gateway_loopback_port: int = DEFAULT_LOOPBACK_PORT
    gateway_control_port: int = DEFAULT_CONTROL_PORT
    spiffe_mount_path: str = DEFAULT_SPIFFE_MOUNT_DIR
    spiffe_trust_domain: str = ""
    spiffe_helper_image: str = ""
    expected_gateway_spiffe_id: str = ""
    work_volume_mode: str = "ephemeral"
    work_volume_size: str = ""
    work_volume_storage_class: str = ""
    allowed_git_host: str = ""
    route_tier: str = "hosted"
    node_selector: dict[str, str] = field(default_factory=dict)
    tolerations: list[dict[str, Any]] = field(default_factory=list)
    resources: dict[str, dict[str, str]] = field(
        default_factory=lambda: {
            "requests": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "64Mi"},
            "limits": {"cpu": "1000m", "memory": "1Gi", "ephemeral-storage": "256Mi"},
        }
    )

    @classmethod
    def from_config_dict(cls, cfg: dict[str, Any]) -> "SessionPodConfig":
        sp = cfg.get("sessionPod") if isinstance(cfg.get("sessionPod"), dict) else {}
        desktop = cfg.get("desktop") if isinstance(cfg.get("desktop"), dict) else {}
        image = str(sp.get("image") or cfg.get("sessionImage") or "").strip()
        grace = int(sp.get("terminationGracePeriodSeconds", 15))
        if not (0 <= grace <= 30):
            raise ValueError(f"sessionPod.terminationGracePeriodSeconds must be 0..30 (A7), got {grace}")
        deadline = int(sp.get("activeDeadlineSeconds", DEFAULT_ACTIVE_DEADLINE_SECONDS))
        if not (300 <= deadline <= 86400):
            raise ValueError(f"sessionPod.activeDeadlineSeconds must be 300..86400, got {deadline}")
        agent_port = int(sp.get("agentPort") or cfg.get("agentPort") or AGENT_DEFAULT_PORT)
        if not (1 <= agent_port <= 65535):
            raise ValueError(f"agentPort must be 1..65535, got {agent_port}")

        codex_mode = str(sp.get("codexMode") or desktop.get("codexMode") or "pod").strip()
        if codex_mode not in ALLOWED_CODEX_MODES:
            raise ValueError(f"invalid codexMode {codex_mode!r}; expected 'pod' or 'tab'")

        gw_cfg = desktop.get("gateway") if isinstance(desktop.get("gateway"), dict) else {}
        gateway_url = str(sp.get("gatewayUrl") or (gw_cfg.get("url") if gw_cfg.get("enabled") else "") or "").strip()
        gw_port = int(sp.get("gatewayLoopbackPort") or gw_cfg.get("loopbackPort") or DEFAULT_LOOPBACK_PORT)
        gw_ctrl_port = int(sp.get("gatewayControlPort") or gw_cfg.get("controlPort") or DEFAULT_CONTROL_PORT)
        spiffe_helper_image = str(sp.get("spiffeHelperImage") or gw_cfg.get("spiffeHelperImage") or "").strip()
        expected_gw_spiffe = str(
            sp.get("expectedGatewaySpiffeId") or gw_cfg.get("expectedSpiffeId") or ""
        ).strip()
        if gateway_url:
            if not _DESKTOP_AVAILABLE or compute_gateway_control_signature is None:
                raise RuntimeError(
                    "desktop gateway_bridge module is required when gatewayUrl is configured"
                )
            if not gateway_url.startswith("https://"):
                raise ValueError(f"gatewayUrl must use https:// for SPIFFE TLS 1.3 mTLS, got {gateway_url!r}")
            if not (1 <= gw_port <= 65535) or gw_port == agent_port:
                raise ValueError(f"gatewayLoopbackPort must be 1..65535 and distinct from agentPort, got {gw_port}")
            if not (1 <= gw_ctrl_port <= 65535) or gw_ctrl_port in (agent_port, gw_port):
                raise ValueError(
                    f"gatewayControlPort must be 1..65535 and distinct from agent/loopback ports, got {gw_ctrl_port}"
                )
            if not _is_valid_digest_pinned_image(spiffe_helper_image):
                raise ValueError(
                    f"spiffeHelperImage must carry a non-zero @sha256 digest pin when gatewayUrl is set, got {spiffe_helper_image!r}"
                )
        spiffe_mount = str(sp.get("spiffeMountPath") or gw_cfg.get("spiffeMountPath") or DEFAULT_SPIFFE_MOUNT_DIR).strip()
        spiffe_td = str(sp.get("spiffeTrustDomain") or gw_cfg.get("trustDomain") or "").strip()

        wv_cfg = desktop.get("workVolume") if isinstance(desktop.get("workVolume"), dict) else {}
        work_vol_mode = str(sp.get("workVolumeMode") or wv_cfg.get("mode") or "ephemeral").strip()
        if work_vol_mode not in ALLOWED_WORK_VOLUME_MODES:
            raise ValueError(f"invalid workVolume.mode {work_vol_mode!r}")
        work_vol_size = str(sp.get("workVolumeSize") or wv_cfg.get("size") or "").strip()
        work_vol_sc = str(sp.get("workVolumeStorageClass") or wv_cfg.get("storageClassName") or "").strip()
        if work_vol_mode == "persistent-per-user":
            if not _DESKTOP_AVAILABLE or parse_work_volume_size_bytes is None:
                raise RuntimeError(
                    "desktop pvc_manager module is required when workVolume.mode == persistent-per-user"
                )
            if not work_vol_size:
                raise ValueError("workVolume.size (1Gi..100Gi) is required when workVolume.mode == persistent-per-user")
            parse_work_volume_size_bytes(work_vol_size)

        git_cfg = desktop.get("git") if isinstance(desktop.get("git"), dict) else {}
        raw_git_host = str(sp.get("allowedGitHost") or git_cfg.get("allowedHost") or "").strip()
        if raw_git_host and (not _DESKTOP_AVAILABLE or normalize_declared_git_host is None):
            raise RuntimeError(
                "desktop git_credential module is required when allowedGitHost is configured"
            )
        allowed_git_host = normalize_declared_git_host(raw_git_host) if raw_git_host else ""

        raw_route_tier = str(sp.get("routeTier") or desktop.get("routeTier") or "").strip()
        if raw_route_tier:
            if raw_route_tier not in ("hosted", "self-hosted"):
                raise ValueError(f"invalid routeTier {raw_route_tier!r}; expected 'hosted' or 'self-hosted'")
            route_tier = raw_route_tier
        else:
            raw_dc = str(desktop.get("dataClass") or "").strip()
            raw_classes = desktop.get("dataClasses")
            dc_list = (
                [str(c).strip() for c in raw_classes if str(c).strip()]
                if isinstance(raw_classes, list) and raw_classes
                else ["public", "normal", "confidential"]
            )
            if not raw_dc:
                # Fail closed to self-hosted when desktop.gateway is enabled without explicit dataClass.
                route_tier = "self-hosted" if gateway_url else "hosted"
            else:
                raw_cl = desktop.get("hostedModelClearance") if "hostedModelClearance" in desktop else None
                cl_str = str(raw_cl).strip() if raw_cl is not None and str(raw_cl).strip() else ""
                if raw_dc not in dc_list:
                    route_tier = "self-hosted"
                elif cl_str:
                    route_tier = "self-hosted" if (cl_str not in dc_list or dc_list.index(raw_dc) > dc_list.index(cl_str)) else "hosted"
                else:
                    route_tier = "hosted" if raw_dc in ("public", "normal") else "self-hosted"

        raw_ns = sp.get("nodeSelector")
        node_sel = {str(k): str(v) for k, v in raw_ns.items()} if isinstance(raw_ns, dict) else {}
        raw_tols = sp.get("tolerations")
        tols = [dict(t) for t in raw_tols if isinstance(t, dict)] if isinstance(raw_tols, list) else []
        raw_res = sp.get("resources")
        default_res = {
            "requests": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "64Mi"},
            "limits": {"cpu": "1000m", "memory": "1Gi", "ephemeral-storage": "256Mi"},
        }
        resources = raw_res if isinstance(raw_res, dict) and raw_res else default_res
        return cls(
            image=image,
            image_pull_policy=str(sp.get("imagePullPolicy") or "IfNotPresent"),
            agent_port=agent_port,
            service_account_name=str(sp.get("serviceAccountName") or "terminal-session"),
            runtime_class_name=str(sp.get("runtimeClassName") or cfg.get("runtimeClassName") or "").strip(),
            task_label=str(sp.get("taskLabel") or cfg.get("taskLabel") or "").strip(),
            termination_grace_period_seconds=grace,
            active_deadline_seconds=deadline,
            scratch_size_limit=str(sp.get("scratchSizeLimit") or "512Mi"),
            work_dir=str(sp.get("workDir") or "").strip(),
            codex_mode=codex_mode,
            gateway_url=gateway_url,
            gateway_loopback_port=gw_port,
            gateway_control_port=gw_ctrl_port,
            spiffe_mount_path=spiffe_mount,
            spiffe_trust_domain=spiffe_td,
            spiffe_helper_image=spiffe_helper_image,
            expected_gateway_spiffe_id=expected_gw_spiffe,
            work_volume_mode=work_vol_mode,
            work_volume_size=work_vol_size,
            work_volume_storage_class=work_vol_sc,
            allowed_git_host=allowed_git_host,
            route_tier=route_tier,
            node_selector=node_sel,
            tolerations=tols,
            resources=resources,
        )


class K8sApiError(RuntimeError):
    """Error returned by the Kubernetes API transport."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"Kubernetes API HTTP {status}: {message}")
        self.status = status
        self.message = message


class K8sTransport(Protocol):
    """Minimal HTTP/JSON transport interface for Kubernetes API calls (unit-testable with mock)."""

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]: ...


class InClusterK8sTransport:
    """In-cluster ServiceAccount HTTPS transport using Python stdlib only."""

    def __init__(
        self,
        *,
        api_server: str | None = None,
        token_path: Path = SA_TOKEN_PATH,
        ca_path: Path = SA_CA_PATH,
        timeout: float = 10.0,
    ) -> None:
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "").strip()
        port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS") or os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if api_server:
            self._base_url = api_server.rstrip("/")
        elif host:
            bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
            self._base_url = f"https://{bracketed}:{port}"
        else:
            raise RuntimeError("KUBERNETES_SERVICE_HOST is not set for in-cluster k8s backend")
        self._token_path = token_path
        self._ca_path = ca_path
        self._timeout = timeout
        self._ssl_ctx = ssl.create_default_context(cafile=str(ca_path) if ca_path.is_file() else None)
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def _read_token(self) -> str:
        return self._token_path.read_text(encoding="utf-8").strip()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self._base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self._read_token()}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = content_type
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self._timeout, context=self._ssl_ctx) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except HTTPError as err:
            try:
                raw = err.read().decode("utf-8", errors="replace")
            finally:
                err.close()
            try:
                parsed = json.loads(raw) if raw.strip() else {"message": raw}
            except json.JSONDecodeError:
                parsed = {"message": raw}
            return err.code, parsed


def _audit_container_security(
    container: dict[str, Any],
    kind_label: str,
    *,
    expected_image: str | None = None,
    pod_seccomp_ok: bool = False,
) -> list[str]:
    errs: list[str] = []
    cname = str(container.get("name", "<unnamed>"))
    sc = container.get("securityContext") or {}
    if expected_image and str(container.get("image") or "") != expected_image:
        errs.append(f"{kind_label} {cname} image does not match pinned image")
    if sc.get("privileged") is True:
        errs.append(f"{kind_label} {cname} must not be privileged")
    if sc.get("runAsNonRoot") is not True:
        errs.append(f"{kind_label} {cname} must set runAsNonRoot=true")
    if sc.get("runAsUser") == 0:
        errs.append(f"{kind_label} {cname} must not set runAsUser=0")
    if sc.get("readOnlyRootFilesystem") is not True:
        errs.append(f"{kind_label} {cname} must set readOnlyRootFilesystem=true")
    if sc.get("allowPrivilegeEscalation") is not False:
        errs.append(f"{kind_label} {cname} must set allowPrivilegeEscalation=false")
    caps = sc.get("capabilities") or {}
    drop_caps = caps.get("drop") or []
    add_caps = caps.get("add") or []
    if "ALL" not in drop_caps:
        errs.append(f"{kind_label} {cname} must drop ALL capabilities")
    if add_caps:
        errs.append(f"{kind_label} {cname} must not add capabilities")
    c_seccomp = (sc.get("seccompProfile") or {}).get("type")
    if not (c_seccomp == "RuntimeDefault" or (c_seccomp is None and pod_seccomp_ok)):
        errs.append(f"{kind_label} {cname} must set RuntimeDefault seccompProfile")
    return errs


FORBIDDEN_USER_CONTAINER_VOLUMES: frozenset[str] = frozenset(
    {"spiffe-workload-socket", "spiffe-svid", "spiffe-helper-config", "gateway-control-secret"}
)


def audit_warm_pod_security(
    pod: dict[str, Any],
    label_prefix: str = "nexus.workspace",
    *,
    expected_image: str | None = None,
    expected_spiffe_helper_image: str | None = None,
    expected_uid: str | None = None,
    allow_claimed: bool = False,
) -> list[str]:
    """Fail-closed security audit verifying provenance, lifecycle readiness, SPIFFE isolation, and restricted PSS (C1/H6/L2)."""
    errors: list[str] = []
    meta = pod.get("metadata") or {}
    labels = meta.get("labels") or {}
    spec = pod.get("spec") or {}
    status = pod.get("status") or {}

    if meta.get("deletionTimestamp"):
        errors.append("pod is terminating (deletionTimestamp set)")
    if expected_uid is not None and str(meta.get("uid") or "") != expected_uid:
        errors.append("pod UID does not match broker-created provenance")
    if labels.get("component") != "terminal-session":
        errors.append("pod missing component=terminal-session label")
    if not allow_claimed:
        if labels.get(f"{label_prefix}/warm-pool") != "ready":
            errors.append(f"pod is not labelled {label_prefix}/warm-pool=ready")
        if labels.get(f"{label_prefix}/owner-sub-hash") or labels.get("owner-sub-hash"):
            errors.append("pod already carries an owner-sub-hash label")
    if f"{label_prefix}/component" in labels:
        errors.append("pod must not carry <labelPrefix>/component (A8)")
    if spec.get("automountServiceAccountToken") is not False:
        errors.append("pod must set automountServiceAccountToken=false")
    if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
        errors.append("pod must disable hostNetwork, hostPID, and hostIPC")

    pod_sc = spec.get("securityContext") or {}
    if pod_sc.get("runAsNonRoot") is not True:
        errors.append("pod securityContext must set runAsNonRoot=true")
    if pod_sc.get("runAsUser") == 0:
        errors.append("pod securityContext must not set runAsUser=0")
    pod_seccomp_ok = (pod_sc.get("seccompProfile") or {}).get("type") == "RuntimeDefault"
    if not pod_seccomp_ok:
        errors.append("pod securityContext must set seccompProfile.type=RuntimeDefault")

    csi_vol_names = {
        str(v.get("name") or "")
        for v in (spec.get("volumes") or [])
        if isinstance(v, dict) and isinstance(v.get("csi"), dict)
    }
    containers = spec.get("containers") or []
    if not containers:
        errors.append("pod has no containers")
    for container in containers:
        errors.extend(
            _audit_container_security(
                container, "container", expected_image=expected_image, pod_seccomp_ok=pod_seccomp_ok
            )
        )
        # L2: User container MUST NEVER mount SPIFFE CSI/SVID volumes or gateway-control-secret!
        if str(container.get("name") or "") == "session-agent":
            for vm in container.get("volumeMounts") or []:
                vname = str((vm or {}).get("name") or "")
                if vname in FORBIDDEN_USER_CONTAINER_VOLUMES or vname in csi_vol_names:
                    errors.append(f"session-agent must not mount isolated sidecar volume {vname!r}")
    for init_c in spec.get("initContainers") or []:
        init_name = str(init_c.get("name") or "")
        init_exp_img = (
            expected_spiffe_helper_image
            if (init_name in SPIFFE_HELPER_CONTAINERS and expected_spiffe_helper_image)
            else expected_image
        )
        errors.extend(
            _audit_container_security(
                init_c, "initContainer", expected_image=init_exp_img, pod_seccomp_ok=pod_seccomp_ok
            )
        )

    if status.get("phase") != "Running":
        errors.append(f"pod phase is {status.get('phase')!r}, expected 'Running'")
    pod_ip = str(status.get("podIP") or "").strip()
    if not pod_ip:
        errors.append("pod has no status.podIP assigned")
    else:
        try:
            ipaddress.ip_address(pod_ip)
        except ValueError:
            errors.append(f"pod has invalid status.podIP {pod_ip!r}")

    conditions = status.get("conditions") or []
    ready_conds = [c for c in conditions if isinstance(c, dict) and c.get("type") == "Ready"]
    if not ready_conds or ready_conds[-1].get("status") != "True":
        errors.append("pod Ready condition is missing or not True")

    return errors


def build_warm_pod_manifest(
    *,
    pod_name: str,
    namespace: str,
    secret_name: str,
    pod_config: SessionPodConfig,
    label_prefix: str = "nexus.workspace",
    work_pvc_name: str | None = None,
    owner_sub_hash: str | None = None,
    session_id: str | None = None,
    gateway_control_secret_name: str | None = None,
) -> dict[str, Any]:
    """Builds a restricted-PSS session Pod manifest mounting its per-pod 0440 Secret (zero env secrets).

    When `pod_config.gateway_url` is set, SPIFFE SVID delivery (`csi.spiffe.io` Workload API socket ->
    `spiffe-helper` initContainer + native sidecar) and `SpiffeGatewayForwarder` (`gateway-bridge`
    sidecar) are strictly isolated in dedicated UID `65533` sidecar containers; the user `session-agent`
    container (UID `65532`) NEVER mounts `csi.spiffe.io`, `spiffe-svid`, or `gateway-control-secret`
    and reaches the forwarder strictly via `127.0.0.1:<gateway_loopback_port>`.
    """
    image = pod_config.image
    if not _is_valid_digest_pinned_image(image):
        raise ValueError(f"session pod image must carry a non-zero @sha256 digest pin: {image!r}")
    if pod_config.task_label == "betrieb":
        raise ValueError("session pod task_label must not be 'betrieb' (reserved for layer-owned pods under A5)")
    if not (0 <= pod_config.termination_grace_period_seconds <= 30):
        raise ValueError("terminationGracePeriodSeconds must be 0..30 (A7)")

    labels: dict[str, str] = {
        "component": "terminal-session",
        "app.kubernetes.io/name": "terminal-session",
        "app.kubernetes.io/component": "terminal-session",
        f"{label_prefix}/warm-pool": "claimed" if owner_sub_hash else "ready",
    }
    if owner_sub_hash:
        labels[f"{label_prefix}/owner-sub-hash"] = owner_sub_hash
    if session_id:
        labels[f"{label_prefix}/session-id"] = session_id
    if pod_config.task_label:
        labels[f"{label_prefix}/task"] = pod_config.task_label

    pod_sec_ctx: dict[str, Any] = {
        "runAsNonRoot": True,
        "runAsUser": 65532,
        "runAsGroup": 65532,
        "fsGroup": 65532,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    if work_pvc_name:
        pod_sec_ctx["fsGroupChangePolicy"] = "OnRootMismatch"

    spec: dict[str, Any] = {
        "serviceAccountName": pod_config.service_account_name,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": pod_config.termination_grace_period_seconds,
        "activeDeadlineSeconds": pod_config.active_deadline_seconds,
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "shareProcessNamespace": False,
        "securityContext": pod_sec_ctx,
        "containers": [
            {
                "name": "session-agent",
                "image": image,
                "imagePullPolicy": pod_config.image_pull_policy,
                "command": ["python3", "/opt/terminal-workbench/session_agent.py"],
                "args": [
                    "--host",
                    "0.0.0.0",
                    "--port",
                    str(pod_config.agent_port),
                    "--scratch-dir",
                    "/tmp/sandbox",
                    "--secret-file",
                    AGENT_SECRET_FILE,
                ],
                "ports": [{"name": "pty", "containerPort": pod_config.agent_port, "protocol": "TCP"}],
                "env": [
                    {"name": "HOME", "value": "/home/nonroot"},
                    {"name": "TMPDIR", "value": "/tmp"},
                    {"name": "CODEX_HOME", "value": "/home/nonroot/.codex"},
                    {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
                ],
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "resources": pod_config.resources,
                "readinessProbe": {
                    "httpGet": {"path": "/healthz", "port": "pty"},
                    "initialDelaySeconds": 1,
                    "periodSeconds": 3,
                },
                "volumeMounts": [
                    {"name": "home-scratch", "mountPath": "/home/nonroot"},
                    {"name": "tmp-scratch", "mountPath": "/tmp"},
                    {"name": "agent-secret", "mountPath": AGENT_SECRET_MOUNT_DIR, "readOnly": True},
                ],
            }
        ],
        "volumes": [
            {"name": "home-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": pod_config.scratch_size_limit}},
            {"name": "tmp-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": pod_config.scratch_size_limit}},
            {
                "name": "agent-secret",
                "secret": {
                    "secretName": secret_name,
                    "defaultMode": 0o440,
                    "items": [{"key": "secret", "path": "secret"}],
                },
            },
        ],
    }
    if pod_config.runtime_class_name:
        spec["runtimeClassName"] = pod_config.runtime_class_name

    wdir_resolved = ""
    if pod_config.work_dir or work_pvc_name:
        wdir = (pod_config.work_dir or "/work").rstrip("/")
        if not WORK_DIR_RE.fullmatch(wdir) or ".." in wdir.split("/"):
            raise ValueError(
                f"invalid sessionPod.workDir {pod_config.work_dir!r} (must match ^/work(/[a-z0-9][a-z0-9._-]*)*$)"
            )
        wdir_resolved = wdir
        spec["containers"][0]["args"].extend(["--work-dir", wdir])
        if work_pvc_name:
            if not _DESKTOP_AVAILABLE or build_work_volume_pod_patch is None:
                raise RuntimeError("desktop pvc_manager module is required to mount persistent work volumes")
            vol_spec, mount_spec = build_work_volume_pod_patch(work_pvc_name, mount_path=wdir)
            spec["containers"][0]["volumeMounts"].append(mount_spec)
            spec["volumes"].append(vol_spec)
        else:
            spec["containers"][0]["volumeMounts"].append({"name": "work-scratch", "mountPath": wdir})
            spec["volumes"].append(
                {"name": "work-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": pod_config.scratch_size_limit}}
            )

    if pod_config.gateway_url:
        if not _DESKTOP_AVAILABLE:
            raise RuntimeError("desktop gateway_bridge module is required when gatewayUrl is configured")
        if not _is_valid_digest_pinned_image(pod_config.spiffe_helper_image):
            raise ValueError(
                f"sessionPod.spiffeHelperImage must carry a non-zero @sha256 digest pin: {pod_config.spiffe_helper_image!r}"
            )
        spiffe_dir = (pod_config.spiffe_mount_path or DEFAULT_SPIFFE_MOUNT_DIR).rstrip("/") or "/"
        forbidden_spiffe = {
            "/",
            "/tmp",
            "/home/nonroot",
            AGENT_SECRET_MOUNT_DIR,
            GATEWAY_SECRET_MOUNT_DIR,
            SPIFFE_WORKLOAD_SOCKET_DIR,
            SPIFFE_HELPER_CONFIG_DIR,
        }
        if wdir_resolved:
            forbidden_spiffe.add(wdir_resolved)
        if not spiffe_dir.startswith("/") or ".." in spiffe_dir.split("/") or spiffe_dir in forbidden_spiffe:
            raise ValueError(f"invalid sessionPod.spiffeMountPath {pod_config.spiffe_mount_path!r}")

        gw_ctrl_port = int(pod_config.gateway_control_port)
        if not (1 <= gw_ctrl_port <= 65535) or gw_ctrl_port in (pod_config.agent_port, pod_config.gateway_loopback_port):
            raise ValueError(f"invalid gateway_control_port {gw_ctrl_port}")

        gw_secret_name = gateway_control_secret_name or f"{pod_name}-gw-secret"

        if pod_config.route_tier not in ("hosted", "self-hosted"):
            raise ValueError(f"invalid route_tier {pod_config.route_tier!r}")

        # User container ONLY learns loopback port, mode, and W10 route tier — ZERO csi.spiffe.io, SVID PEM, or control secret mount!
        spec["containers"][0]["args"].extend(
            [
                "--gateway-url",
                pod_config.gateway_url,
                "--gateway-loopback-port",
                str(pod_config.gateway_loopback_port),
                "--agent-mode",
                pod_config.codex_mode,
                "--route-tier",
                pod_config.route_tier,
            ]
        )

        # L1: Isolated primary UID & GID 65533 (kubelet adds pod fsGroup 65532 as supplementary GID for 0440 Secret/emptyDir).
        sidecar_sec_ctx: dict[str, Any] = {
            "runAsNonRoot": True,
            "runAsUser": GATEWAY_SIDECAR_UID,
            "runAsGroup": GATEWAY_SIDECAR_UID,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        }
        spiffe_helper_resources: dict[str, dict[str, str]] = {
            "requests": {"cpu": "10m", "memory": "32Mi", "ephemeral-storage": "16Mi"},
            "limits": {"cpu": "100m", "memory": "64Mi", "ephemeral-storage": "32Mi"},
        }
        spiffe_helper_mounts = [
            {"name": "spiffe-workload-socket", "mountPath": SPIFFE_WORKLOAD_SOCKET_DIR, "readOnly": True},
            {"name": "spiffe-svid", "mountPath": spiffe_dir, "readOnly": False},
            {"name": "spiffe-helper-config", "mountPath": SPIFFE_HELPER_CONFIG_DIR, "readOnly": True},
        ]

        # Canonical SPIRE SVID delivery matching SPEC.md:761 (`spiffe-helper` initContainer + native sidecar).
        spec["initContainers"] = [
            {
                "name": "spiffe-svid-init",
                "image": pod_config.spiffe_helper_image,
                "imagePullPolicy": pod_config.image_pull_policy,
                "args": ["-config", f"{SPIFFE_HELPER_CONFIG_DIR}/helper.conf", "-daemon-mode=false"],
                "securityContext": dict(sidecar_sec_ctx),
                "resources": spiffe_helper_resources,
                "volumeMounts": list(spiffe_helper_mounts),
            },
            {
                "name": "spiffe-svid",
                "image": pod_config.spiffe_helper_image,
                "imagePullPolicy": pod_config.image_pull_policy,
                "restartPolicy": "Always",
                "args": ["-config", f"{SPIFFE_HELPER_CONFIG_DIR}/helper.conf", "-daemon-mode=true"],
                "securityContext": dict(sidecar_sec_ctx),
                "resources": spiffe_helper_resources,
                "volumeMounts": list(spiffe_helper_mounts),
            },
        ]

        gw_args = [
            "--gateway-url",
            pod_config.gateway_url,
            "--spiffe-dir",
            spiffe_dir,
            "--loopback-port",
            str(pod_config.gateway_loopback_port),
            "--control-port",
            str(gw_ctrl_port),
            "--control-secret-file",
            GATEWAY_SECRET_FILE,
            "--agent-mode",
            pod_config.codex_mode,
            "--route-tier",
            pod_config.route_tier,
        ]
        if pod_config.expected_gateway_spiffe_id:
            gw_args.extend(["--expected-gateway-spiffe-id", pod_config.expected_gateway_spiffe_id])

        # Isolated UID 65533 gateway-bridge sidecar: sole holder of SVID PEMs & gateway-control-secret.
        spec["containers"].append(
            {
                "name": "gateway-bridge",
                "image": image,
                "imagePullPolicy": pod_config.image_pull_policy,
                "command": ["python3", "/opt/terminal-workbench/desktop/gateway_bridge.py"],
                "args": gw_args,
                "ports": [{"name": "gw-ctrl", "containerPort": gw_ctrl_port, "protocol": "TCP"}],
                "env": [
                    {"name": "TMPDIR", "value": "/tmp"},
                    {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
                ],
                "securityContext": dict(sidecar_sec_ctx),
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeral-storage": "16Mi"},
                    "limits": {"cpu": "250m", "memory": "128Mi", "ephemeral-storage": "32Mi"},
                },
                "readinessProbe": {
                    "httpGet": {"path": "/healthz", "port": "gw-ctrl"},
                    "initialDelaySeconds": 1,
                    "periodSeconds": 3,
                },
                "volumeMounts": [
                    {"name": "spiffe-svid", "mountPath": spiffe_dir, "readOnly": True},
                    {"name": "gateway-control-secret", "mountPath": GATEWAY_SECRET_MOUNT_DIR, "readOnly": True},
                    {"name": "gw-tmp", "mountPath": "/tmp"},
                ],
            }
        )

        # A8: csi.spiffe.io with readOnly=true is the sole permitted CSI volume driver, mounted ONLY on spiffe-helper.
        spec["volumes"].extend(
            [
                {
                    "name": "spiffe-workload-socket",
                    "csi": {
                        "driver": "csi.spiffe.io",
                        "readOnly": True,
                    },
                },
                {
                    "name": "spiffe-svid",
                    "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"},
                },
                {
                    "name": "spiffe-helper-config",
                    "configMap": {
                        "name": SPIFFE_HELPER_CONFIGMAP_NAME,
                        "defaultMode": 0o444,
                    },
                },
                {
                    "name": "gateway-control-secret",
                    "secret": {
                        "secretName": gw_secret_name,
                        "defaultMode": 0o440,
                        "items": [{"key": "secret", "path": "secret"}],
                    },
                },
                {
                    "name": "gw-tmp",
                    "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"},
                },
            ]
        )

    if pod_config.allowed_git_host:
        spec["containers"][0]["args"].extend(["--allowed-git-host", pod_config.allowed_git_host])
    if pod_config.node_selector:
        spec["nodeSelector"] = dict(pod_config.node_selector)
    if pod_config.tolerations:
        spec["tolerations"] = [dict(t) for t in pod_config.tolerations]

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": spec,
    }


def build_pod_secret_manifest(
    *,
    secret_name: str,
    namespace: str,
    pod_name: str,
    pod_uid: str,
    agent_secret: str,
) -> dict[str, Any]:
    """Builds a per-pod 0440 (root:65532) Secret owned by its Pod for automatic Kubernetes garbage collection."""
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": secret_name,
            "namespace": namespace,
            "labels": {
                "component": "terminal-session",
                "app.kubernetes.io/part-of": "terminal-workbench",
            },
            "ownerReferences": [
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod_name,
                    "uid": pod_uid,
                    "controller": True,
                    "blockOwnerDeletion": False,
                }
            ],
        },
        "data": {
            "secret": base64.b64encode(agent_secret.encode("utf-8")).decode("ascii"),
        },
    }


class _K8sWebSocketProxyAttachment(ClientAttachment):
    """Live RFC 6455 WebSocket proxy connecting broker directly to `ws://<podIP>:<port>/pty`."""

    def __init__(
        self,
        ws_client: AsyncWebSocketClient,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._ws = ws_client
        self._on_output = on_output
        self._on_exit = on_exit
        self._detached = False
        self._reader_task = asyncio.get_running_loop().create_task(self._pump_upstream())

    async def _pump_upstream(self) -> None:
        try:
            while not self._detached and not self._ws.closed:
                msg = await self._ws.recv()
                if msg.opcode == OP_BINARY:
                    self._on_output(msg.payload)
        except (WebSocketClosed, WebSocketError, asyncio.CancelledError):
            pass
        finally:
            if not self._detached:
                self._on_exit()

    async def write(self, data: bytes) -> None:
        if self._detached or self._ws.closed or not data:
            return
        await self._ws.send_binary(data)

    async def resize(self, cols: int, rows: int) -> None:
        if self._detached or self._ws.closed:
            return
        await self._ws.send_text(json.dumps({"type": "resize", "cols": int(cols), "rows": int(rows)}))

    async def detach(self) -> None:
        if self._detached:
            return
        self._detached = True
        self._reader_task.cancel()
        try:
            await self._reader_task
        except BaseException:
            pass
        await self._ws.close(1000, "client detached")


class KubernetesWarmPoolBackend(RuntimeBackend):
    """Sole manager of per-Stream session pods (ephemeral warm pool OR persistent-per-user RWO PVC)."""

    backend_name = "k8s"

    def __init__(
        self,
        *,
        namespace: str,
        pod_config: SessionPodConfig,
        label_prefix: str = "nexus.workspace",
        warm_pool_size: int = 3,
        warm_pod_max_age_seconds: float | None = None,
        claimed_orphan_grace_seconds: float = 15.0,
        pool_refresh_ttl_seconds: float = 1.0,
        persistent_pod_ready_timeout_seconds: float = 60.0,
        persistent_pod_poll_interval_seconds: float = 0.25,
        transport: K8sTransport | None = None,
    ) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace) or namespace == "kube-system":
            raise ValueError(f"invalid terminal.namespace {namespace!r}")
        if not _is_valid_digest_pinned_image(pod_config.image):
            raise ValueError("k8s backend requires a digest-pinned session pod image")
        self.namespace = namespace
        self.pod_config = pod_config
        self.label_prefix = label_prefix
        if self.pod_config.gateway_url and not _DESKTOP_AVAILABLE:
            raise RuntimeError("desktop gateway_bridge module is required when gatewayUrl is configured")
        if self.pod_config.allowed_git_host and not _DESKTOP_AVAILABLE:
            raise RuntimeError("desktop git_credential module is required when allowedGitHost is configured")
        if self.pod_config.work_volume_mode == "persistent-per-user" and (
            not _DESKTOP_AVAILABLE or UserWorkPvcManager is None
        ):
            raise RuntimeError(
                "desktop pvc_manager module is required when workVolume.mode == persistent-per-user"
            )
        self.pvc_manager: UserWorkPvcManager | None = (
            UserWorkPvcManager(
                namespace=self.namespace,
                transport=transport if transport is not None else InClusterK8sTransport(),
                label_prefix=self.label_prefix,
                default_size=self.pod_config.work_volume_size,
                storage_class_name=self.pod_config.work_volume_storage_class or None,
            )
            if self.pod_config.work_volume_mode == "persistent-per-user"
            else None
        )
        # R1-M3: persistent-per-user RWO pods are created on demand; never maintain unused warm pods.
        self.warm_pool_size = 0 if self.pvc_manager is not None else max(0, int(warm_pool_size))
        self.warm_pod_max_age_seconds = (
            float(warm_pod_max_age_seconds)
            if warm_pod_max_age_seconds is not None
            else max(60.0, float(pod_config.active_deadline_seconds) / 2.0)
        )
        self.claimed_orphan_grace_seconds = max(0.0, float(claimed_orphan_grace_seconds))
        self._pool_refresh_ttl_seconds = max(0.0, float(pool_refresh_ttl_seconds))
        self._persistent_ready_timeout = max(0.5, float(persistent_pod_ready_timeout_seconds))
        self._persistent_poll_interval = max(0.01, float(persistent_pod_poll_interval_seconds))
        self._pool_refreshed_at = float("-inf")
        self._pool_refresh_lock = asyncio.Lock()
        self._transport: K8sTransport = (
            self.pvc_manager._transport  # type: ignore[assignment]
            if self.pvc_manager is not None
            else (transport if transport is not None else InClusterK8sTransport())
        )
        self._claim_latencies_ms: deque[float] = deque(maxlen=64)
        self._last_ready_count = 0
        # Provenance maps: pod_name -> (pod_uid, secret_name, pod_secret)
        self._owned_pods: dict[str, tuple[str, str, str]] = {}
        self._owned_gw_secrets: dict[str, tuple[str, str]] = {}
        self._pod_created_at: dict[str, float] = {}
        self._pod_claimed_at: dict[str, float] = {}
        self._in_flight_claims: set[str] = set()
        # Active claimed endpoints
        self._pod_endpoints: dict[str, tuple[str, int, str]] = {}
        self._pod_gw_endpoints: dict[str, tuple[str, int, str]] = {}
        self._pod_identities: dict[str, tuple[str, str]] = {}  # pod_name -> (owner_sub_hash, session_id)
        self._persistent_lock = threading.Lock()
        self._active_persistent_owner_pods: dict[str, str] = {}  # owner_sub_hash -> pod_name
        self._callback_seen_nonces: dict[str, float] = {}
        self._callback_lock = threading.Lock()
        self._replenish_lock = asyncio.Lock()
        self._replenish_needed = False
        self._replenish_task: asyncio.Task[None] | None = None
        self._shutting_down = False

    def _extract_pod_endpoint(self, pod: dict[str, Any], pod_name: str) -> tuple[str, int]:
        pod_ip = str((pod.get("status") or {}).get("podIP") or "").strip()
        try:
            ipaddress.ip_address(pod_ip)
        except ValueError as exc:
            raise RuntimeError(f"claimed pod {pod_name!r} has invalid status.podIP {pod_ip!r}") from exc
        annotations = (pod.get("metadata") or {}).get("annotations") or {}
        raw_port = annotations.get(f"{self.label_prefix}/agent-port")
        if raw_port is not None:
            try:
                port = int(str(raw_port))
            except ValueError as exc:
                raise RuntimeError(f"invalid agent-port annotation on pod {pod_name!r}") from exc
            if not (1 <= port <= 65535):
                raise RuntimeError(f"out-of-range agent-port {port} on pod {pod_name!r}")
        else:
            port = self.pod_config.agent_port
        return pod_ip, port

    def _extract_gateway_control_port(self, pod: dict[str, Any]) -> int:
        annotations = (pod.get("metadata") or {}).get("annotations") or {}
        raw_port = annotations.get(f"{self.label_prefix}/gateway-control-port")
        if raw_port is not None:
            port = int(str(raw_port))
            if 1 <= port <= 65535:
                return port
        return self.pod_config.gateway_control_port

    def _list_session_pods_sync(self, extra_selector: str = "") -> list[dict[str, Any]]:
        selector = "component=terminal-session"
        if extra_selector:
            selector = f"{selector},{extra_selector}"
        qs = urlencode({"labelSelector": selector})
        status, data = self._transport.request("GET", f"/api/v1/namespaces/{quote(self.namespace)}/pods?{qs}")
        if status != 200:
            raise K8sApiError(status, str(data.get("message", "failed to list session pods")))
        items = data.get("items") or []
        return items if isinstance(items, list) else []

    def _delete_pod_and_secret_sync(self, pod_name: str, secret_name: str | None = None) -> None:
        pod_path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}?gracePeriodSeconds=0"
        del_status, del_resp = self._transport.request("DELETE", pod_path)
        if del_status not in (200, 202, 404):
            raise K8sApiError(del_status, str(del_resp.get("message", f"failed to delete pod {pod_name}")))
        sec = secret_name or f"{pod_name}-secret"
        try:
            self._transport.request("DELETE", f"/api/v1/namespaces/{quote(self.namespace)}/secrets/{quote(sec)}")
        except Exception:  # noqa: BLE001
            pass
        gw_info = self._owned_gw_secrets.pop(pod_name, None)
        if gw_info is not None or self.pod_config.gateway_url:
            gw_sec = gw_info[0] if gw_info is not None else f"{pod_name}-gw-secret"
            try:
                self._transport.request("DELETE", f"/api/v1/namespaces/{quote(self.namespace)}/secrets/{quote(gw_sec)}")
            except Exception:  # noqa: BLE001
                pass
        self._owned_pods.pop(pod_name, None)
        self._pod_created_at.pop(pod_name, None)
        self._pod_claimed_at.pop(pod_name, None)
        self._pod_endpoints.pop(pod_name, None)
        self._pod_gw_endpoints.pop(pod_name, None)
        self._pod_identities.pop(pod_name, None)
        with self._persistent_lock:
            for owner, active_name in list(self._active_persistent_owner_pods.items()):
                if active_name == pod_name:
                    self._active_persistent_owner_pods.pop(owner, None)

    def _create_pod_secrets_sync(
        self,
        *,
        pod_name: str,
        pod_uid: str,
        secret_name: str,
        pod_secret: str,
        gw_secret_name: str | None,
        gw_secret: str | None,
    ) -> None:
        sec_manifest = build_pod_secret_manifest(
            secret_name=secret_name,
            namespace=self.namespace,
            pod_name=pod_name,
            pod_uid=pod_uid,
            agent_secret=pod_secret,
        )
        sec_status, sec_resp = self._transport.request(
            "POST",
            f"/api/v1/namespaces/{quote(self.namespace)}/secrets",
            body=sec_manifest,
        )
        if sec_status not in (200, 201):
            raise K8sApiError(sec_status, str(sec_resp.get("message", f"failed to create secret {secret_name}")))
        if gw_secret_name and gw_secret:
            gw_manifest = build_pod_secret_manifest(
                secret_name=gw_secret_name,
                namespace=self.namespace,
                pod_name=pod_name,
                pod_uid=pod_uid,
                agent_secret=gw_secret,
            )
            gw_status, gw_resp = self._transport.request(
                "POST",
                f"/api/v1/namespaces/{quote(self.namespace)}/secrets",
                body=gw_manifest,
            )
            if gw_status not in (200, 201):
                raise K8sApiError(gw_status, str(gw_resp.get("message", f"failed to create secret {gw_secret_name}")))

    def _cleanup_orphans_sync(self) -> int:
        existing = self._list_session_pods_sync()
        cleaned = 0
        for pod in existing:
            meta = pod.get("metadata") or {}
            pod_name = str(meta.get("name") or "")
            if not pod_name or pod_name in self._owned_pods:
                continue
            try:
                self._delete_pod_and_secret_sync(pod_name)
                if self.pvc_manager is not None:
                    self._wait_pod_deleted_sync(pod_name)
                cleaned += 1
            except Exception:  # noqa: BLE001
                pass
        return cleaned

    def _create_warm_pod_sync(self) -> tuple[str, str]:
        pod_name = f"term-warm-{secrets.token_hex(4)}"
        secret_name = f"{pod_name}-secret"
        pod_secret = secrets.token_hex(32)
        gw_secret_name = f"{pod_name}-gw-secret" if self.pod_config.gateway_url else None
        gw_secret = secrets.token_hex(32) if self.pod_config.gateway_url else None
        pod_manifest = build_warm_pod_manifest(
            pod_name=pod_name,
            namespace=self.namespace,
            secret_name=secret_name,
            pod_config=self.pod_config,
            label_prefix=self.label_prefix,
            gateway_control_secret_name=gw_secret_name,
        )
        status, created_pod = self._transport.request(
            "POST",
            f"/api/v1/namespaces/{quote(self.namespace)}/pods",
            body=pod_manifest,
        )
        if status not in (200, 201):
            raise K8sApiError(status, str(created_pod.get("message", f"failed to create warm pod {pod_name}")))
        pod_uid = str((created_pod.get("metadata") or {}).get("uid") or "").strip()
        if not pod_uid:
            try:
                self._delete_pod_and_secret_sync(pod_name, secret_name)
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"created warm pod {pod_name!r} returned empty metadata.uid")

        try:
            self._create_pod_secrets_sync(
                pod_name=pod_name,
                pod_uid=pod_uid,
                secret_name=secret_name,
                pod_secret=pod_secret,
                gw_secret_name=gw_secret_name,
                gw_secret=gw_secret,
            )
        except Exception:
            try:
                self._delete_pod_and_secret_sync(pod_name, secret_name)
            except Exception:  # noqa: BLE001
                pass
            raise

        self._owned_pods[pod_name] = (pod_uid, secret_name, pod_secret)
        if gw_secret_name and gw_secret:
            self._owned_gw_secrets[pod_name] = (gw_secret_name, gw_secret)
        self._pod_created_at[pod_name] = time.time()
        return pod_name, pod_uid

    def _ensure_warm_pods_sync(self) -> int:
        if self._shutting_down or self.warm_pool_size <= 0:
            self._last_ready_count = 0
            return 0
        now = time.time()
        warm_pods = self._list_session_pods_sync(f"{self.label_prefix}/warm-pool=ready")
        active_owned_warm = 0
        ready_owned_warm = 0

        for pod in warm_pods:
            meta = pod.get("metadata") or {}
            status = pod.get("status") or {}
            pod_name = str(meta.get("name") or "")
            phase = str(status.get("phase") or "")
            if not pod_name:
                continue
            if phase in ("Failed", "Succeeded"):
                try:
                    self._delete_pod_and_secret_sync(pod_name)
                except Exception:  # noqa: BLE001
                    pass
                continue
            owned = self._owned_pods.get(pod_name)
            if owned is None or str(meta.get("uid") or "") != owned[0]:
                continue
            if meta.get("deletionTimestamp"):
                continue
            created_at = self._pod_created_at.get(pod_name, now)
            if (now - created_at) >= self.warm_pod_max_age_seconds:
                try:
                    self._delete_pod_and_secret_sync(pod_name, owned[1])
                except Exception:  # noqa: BLE001
                    pass
                continue
            if phase in ("Pending", "Running", ""):
                active_owned_warm += 1
                if not audit_warm_pod_security(
                    pod,
                    self.label_prefix,
                    expected_image=self.pod_config.image,
                    expected_spiffe_helper_image=self.pod_config.spiffe_helper_image or None,
                    expected_uid=owned[0],
                ):
                    ready_owned_warm += 1

        deficit = max(0, self.warm_pool_size - active_owned_warm)
        created = 0
        for _ in range(deficit):
            if self._shutting_down:
                break
            self._create_warm_pod_sync()
            created += 1
        self._last_ready_count = ready_owned_warm
        return created

    def _reconcile_sync(self, active_slot_ids: set[str], snapshot_at: float) -> int:
        if self._shutting_down:
            return 0
        all_pods = self._list_session_pods_sync()
        protected = active_slot_ids | self._in_flight_claims
        for pod in all_pods:
            meta = pod.get("metadata") or {}
            labels = meta.get("labels") or {}
            pod_name = str(meta.get("name") or "")
            if not pod_name or pod_name in protected:
                continue
            owned = self._owned_pods.get(pod_name)
            if owned is None or str(meta.get("uid") or "") != owned[0]:
                continue
            if labels.get(f"{self.label_prefix}/warm-pool") == "claimed":
                claimed_at = self._pod_claimed_at.get(pod_name, 0.0)
                if (snapshot_at - claimed_at) < self.claimed_orphan_grace_seconds:
                    continue
                try:
                    self._delete_pod_and_secret_sync(pod_name, owned[1])
                except Exception:  # noqa: BLE001
                    pass
        return self._ensure_warm_pods_sync()

    def _schedule_replenish(self) -> None:
        if self._shutting_down or self.warm_pool_size <= 0:
            return
        self._replenish_needed = True
        if self._replenish_task is not None and not self._replenish_task.done():
            return
        self._replenish_task = asyncio.create_task(self._replenish_serialized())

    async def _replenish_serialized(self) -> None:
        async with self._replenish_lock:
            while self._replenish_needed and not self._shutting_down:
                self._replenish_needed = False
                try:
                    await asyncio.to_thread(self._ensure_warm_pods_sync)
                except Exception:  # noqa: BLE001
                    pass

    def _claim_pod_sync(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        candidates = self._list_session_pods_sync(f"{self.label_prefix}/warm-pool=ready")
        audit_failures: list[str] = []

        for pod in candidates:
            meta = pod.get("metadata") or {}
            pod_name = str(meta.get("name") or "")
            rv = str(meta.get("resourceVersion") or "")
            if not pod_name or not rv:
                continue

            owned = self._owned_pods.get(pod_name)
            if owned is None:
                audit_failures.append(f"{pod_name}: foreign pod not owned by this broker")
                continue
            expected_uid, _secret_name, pod_secret = owned
            errs = audit_warm_pod_security(
                pod,
                self.label_prefix,
                expected_image=self.pod_config.image,
                expected_spiffe_helper_image=self.pod_config.spiffe_helper_image or None,
                expected_uid=expected_uid,
            )
            if errs:
                audit_failures.append(f"{pod_name}: {', '.join(errs)}")
                continue

            patch_body: dict[str, Any] = {
                "metadata": {
                    "resourceVersion": rv,
                    "labels": {
                        f"{self.label_prefix}/warm-pool": "claimed",
                        f"{self.label_prefix}/owner-sub-hash": owner_sub_hash,
                        f"{self.label_prefix}/session-id": session_id,
                    },
                }
            }
            path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
            self._in_flight_claims.add(pod_name)
            self._pod_claimed_at[pod_name] = time.time()
            try:
                status, resp = self._transport.request(
                    "PATCH",
                    path,
                    body=patch_body,
                    content_type="application/merge-patch+json",
                )
            except Exception:
                self._in_flight_claims.discard(pod_name)
                raise
            if status == 409:
                self._in_flight_claims.discard(pod_name)
                continue
            if status != 200:
                self._in_flight_claims.discard(pod_name)
                raise K8sApiError(status, str(resp.get("message", f"failed to claim pod {pod_name}")))

            claimed_pod = resp if isinstance(resp, dict) and resp.get("spec") else pod
            try:
                pod_ip, port = self._extract_pod_endpoint(claimed_pod, pod_name)
            except Exception:
                self._in_flight_claims.discard(pod_name)
                raise
            self._pod_endpoints[pod_name] = (pod_ip, port, pod_secret)
            self._pod_identities[pod_name] = (owner_sub_hash, session_id)
            gw_info = self._owned_gw_secrets.get(pod_name)
            if gw_info is not None:
                gw_port = self._extract_gateway_control_port(claimed_pod)
                self._pod_gw_endpoints[pod_name] = (pod_ip, gw_port, gw_info[1])

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._claim_latencies_ms.append(latency_ms)
            self._last_ready_count = max(0, self._last_ready_count - 1)
            slot = SlotHandle(
                slot_id=pod_name,
                backend=self.backend_name,
                root_dir=Path("/home/nonroot"),
                home_dir=Path("/home/nonroot"),
                workspace_dir=Path(self.pod_config.work_dir or "/home/nonroot/workspace"),
                tmp_dir=Path("/tmp"),
                socket_path=None,
                created_at=time.time(),
                owner_sub_hash=owner_sub_hash,
                session_id=session_id,
                claimed_at=time.time(),
                pod_name=pod_name,
                namespace=self.namespace,
            )
            return slot, True, latency_ms

        if audit_failures:
            raise RuntimeError(
                "no compliant broker-owned warm-pool pod available (" + "; ".join(audit_failures) + ")"
            )
        raise RuntimeError(f"no warm-pool pods ready in namespace {self.namespace!r}")

    def _delete_owned_pod_sync(self, pod_name: str, expected_owner_sub_hash: str) -> None:
        path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
        status, pod = self._transport.request("GET", path)
        if status == 404:
            self._owned_pods.pop(pod_name, None)
            self._owned_gw_secrets.pop(pod_name, None)
            self._pod_endpoints.pop(pod_name, None)
            self._pod_gw_endpoints.pop(pod_name, None)
            self._pod_identities.pop(pod_name, None)
            with self._persistent_lock:
                if self._active_persistent_owner_pods.get(expected_owner_sub_hash) == pod_name:
                    self._active_persistent_owner_pods.pop(expected_owner_sub_hash, None)
            return
        if status != 200:
            raise K8sApiError(status, str(pod.get("message", "failed to inspect pod before delete")))
        labels = (pod.get("metadata") or {}).get("labels") or {}
        actual_owner = labels.get(f"{self.label_prefix}/owner-sub-hash")
        if actual_owner != expected_owner_sub_hash:
            raise PermissionError(f"refusing to delete pod {pod_name}: owner-sub-hash mismatch")
        owned = self._owned_pods.get(pod_name)
        sec_name = owned[1] if owned else f"{pod_name}-secret"
        self._delete_pod_and_secret_sync(pod_name, sec_name)

    def _wait_pod_deleted_sync(self, pod_name: str, timeout: float | None = None) -> None:
        """Polls `GET /pods/<pod_name>` until `404` so RWO PVC detaches cleanly before reattach (R1-M3)."""
        deadline = time.monotonic() + (timeout if timeout is not None else min(30.0, self._persistent_ready_timeout))
        path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
        while True:
            status, _data = self._transport.request("GET", path)
            if status == 404:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out waiting for pod {pod_name!r} deletion (RWO detach)")
            time.sleep(self._persistent_poll_interval)

    def _wait_persistent_pod_ready_sync(self, pod_name: str, expected_uid: str) -> dict[str, Any]:
        """Polls `GET /pods/<pod_name>` until `Running` + `Ready=True` + valid `podIP` (R1-H2)."""
        deadline = time.monotonic() + self._persistent_ready_timeout
        path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
        while True:
            status, pod = self._transport.request("GET", path)
            if status == 404:
                raise RuntimeError(f"persistent pod {pod_name!r} vanished while awaiting readiness")
            if status != 200:
                raise K8sApiError(status, str(pod.get("message", f"failed to poll pod {pod_name}")))
            meta = pod.get("metadata") or {}
            if str(meta.get("uid") or "") != expected_uid:
                raise RuntimeError(f"persistent pod {pod_name!r} UID mismatch during readiness poll")
            if meta.get("deletionTimestamp"):
                raise RuntimeError(f"persistent pod {pod_name!r} entered Terminating state before Ready")
            pstatus = pod.get("status") or {}
            phase = str(pstatus.get("phase") or "")
            if phase in ("Failed", "Succeeded"):
                raise RuntimeError(f"persistent pod {pod_name!r} exited early with phase={phase!r}")
            pod_ip = str(pstatus.get("podIP") or "").strip()
            conds = pstatus.get("conditions") or []
            ready_conds = [c for c in conds if isinstance(c, dict) and c.get("type") == "Ready"]
            is_ready = bool(ready_conds and ready_conds[-1].get("status") == "True")
            if phase == "Running" and is_ready and pod_ip:
                try:
                    ipaddress.ip_address(pod_ip)
                    return pod
                except ValueError:
                    pass
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {self._persistent_ready_timeout:.1f}s waiting for persistent pod {pod_name!r} Ready"
                )
            time.sleep(self._persistent_poll_interval)

    async def check_ready(self) -> bool:
        try:
            status, _data = await asyncio.to_thread(
                self._transport.request,
                "GET",
                f"/api/v1/namespaces/{quote(self.namespace)}/pods?limit=1",
            )
            return status == 200
        except Exception:  # noqa: BLE001
            return False

    async def start(self) -> None:
        await asyncio.to_thread(self._cleanup_orphans_sync)
        async with self._replenish_lock:
            await asyncio.to_thread(self._ensure_warm_pods_sync)

    async def shutdown(self) -> None:
        self._shutting_down = True
        if self._replenish_task is not None and not self._replenish_task.done():
            self._replenish_task.cancel()
            try:
                await self._replenish_task
            except BaseException:
                pass
        remaining = list(self._owned_pods.items())
        if remaining:
            tasks = [
                asyncio.to_thread(self._delete_pod_and_secret_sync, pname, info[1])
                for pname, info in remaining
            ]
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=15.0)
            except asyncio.TimeoutError:
                pass

    async def reconcile(self, active_slot_ids: set[str], snapshot_at: float | None = None) -> None:
        snap_ts = time.time() if snapshot_at is None else float(snapshot_at)
        async with self._replenish_lock:
            if self._shutting_down:
                return
            await asyncio.to_thread(self._reconcile_sync, active_slot_ids, snap_ts)

    def _teardown_owner_persistent_pods_sync(self, owner_sub_hash: str) -> None:
        """Deletes every owned session pod belonging to `owner_sub_hash` and waits for `404` detach (R2-M5)."""
        candidates: list[str] = []
        with self._persistent_lock:
            tracked = self._active_persistent_owner_pods.get(owner_sub_hash)
            if tracked:
                candidates.append(tracked)
        pods = self._list_session_pods_sync(f"{self.label_prefix}/owner-sub-hash={owner_sub_hash}")
        for pod in pods:
            pname = str((pod.get("metadata") or {}).get("name") or "")
            if pname and pname not in candidates:
                candidates.append(pname)
        for pname in candidates:
            self._delete_owned_pod_sync(pname, owner_sub_hash)
            self._wait_pod_deleted_sync(pname)
            with self._persistent_lock:
                if self._active_persistent_owner_pods.get(owner_sub_hash) == pname:
                    self._active_persistent_owner_pods.pop(owner_sub_hash, None)

    async def teardown_owner_persistent_pods(self, owner_sub_hash: str) -> None:
        """Ensures no lingering persistent pod still mounts `work-<owner-sub-hash>` before PVC DELETE (R2-M5)."""
        await asyncio.to_thread(self._teardown_owner_persistent_pods_sync, owner_sub_hash)

    async def wipe_user_work_pvc(
        self,
        owner_sub_hash: str,
        *,
        confirm_phrase: str,
        requested_pvc_name: str | None = None,
        teardown_pod_fn: Callable[[], Any] | None = None,
    ) -> WorkVolumeActionResult:
        if self.pvc_manager is None:
            raise RuntimeError("workVolume.mode is not set to persistent-per-user")
        return await asyncio.to_thread(
            self.pvc_manager.wipe_user_work_pvc,
            owner_sub_hash,
            confirm_phrase=confirm_phrase,
            requested_pvc_name=requested_pvc_name,
            teardown_pod_fn=teardown_pod_fn,
        )

    def _create_persistent_user_pod_sync(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        """Ensures/verifies `work-<owner-sub-hash>` PVC ownership, creates a single per-user RWO pod,
        and polls until `Running` + `Ready=True` + valid `podIP` before returning an attachable SlotHandle.
        """
        if self.pvc_manager is None:
            raise RuntimeError("persistent-per-user PVC manager is not configured")
        t0 = time.perf_counter()
        pod_name = f"term-work-{owner_sub_hash[:8]}-{secrets.token_hex(3)}"
        secret_name = f"{pod_name}-secret"
        pod_secret = secrets.token_hex(32)
        gw_secret_name = f"{pod_name}-gw-secret" if self.pod_config.gateway_url else None
        gw_secret = secrets.token_hex(32) if self.pod_config.gateway_url else None

        # R1-M3: Enforce strictly one active persistent pod per owner (prevents RWO Multi-Attach).
        with self._persistent_lock:
            existing_pod = self._active_persistent_owner_pods.get(owner_sub_hash)
            if existing_pod is not None:
                raise RuntimeError(
                    f"owner already has active persistent RWO pod {existing_pod!r} (single-attach enforced)"
                )
            self._active_persistent_owner_pods[owner_sub_hash] = pod_name

        # R1-H2: Protect against concurrent reconcile BEFORE POST /pods.
        self._in_flight_claims.add(pod_name)
        self._pod_claimed_at[pod_name] = time.time()
        pod_created = False
        try:
            pvc_handle = self.pvc_manager.ensure_user_work_pvc(owner_sub_hash)
            pod_manifest = build_warm_pod_manifest(
                pod_name=pod_name,
                namespace=self.namespace,
                secret_name=secret_name,
                pod_config=self.pod_config,
                label_prefix=self.label_prefix,
                work_pvc_name=pvc_handle.pvc_name,
                owner_sub_hash=owner_sub_hash,
                session_id=session_id,
                gateway_control_secret_name=gw_secret_name,
            )
            status, created_pod = self._transport.request(
                "POST",
                f"/api/v1/namespaces/{quote(self.namespace)}/pods",
                body=pod_manifest,
            )
            if status not in (200, 201):
                raise K8sApiError(status, str(created_pod.get("message", f"failed to create persistent pod {pod_name}")))
            pod_created = True
            pod_uid = str((created_pod.get("metadata") or {}).get("uid") or "").strip()
            if not pod_uid:
                raise RuntimeError(f"created persistent pod {pod_name!r} returned empty metadata.uid")

            self._create_pod_secrets_sync(
                pod_name=pod_name,
                pod_uid=pod_uid,
                secret_name=secret_name,
                pod_secret=pod_secret,
                gw_secret_name=gw_secret_name,
                gw_secret=gw_secret,
            )
            self._owned_pods[pod_name] = (pod_uid, secret_name, pod_secret)
            if gw_secret_name and gw_secret:
                self._owned_gw_secrets[pod_name] = (gw_secret_name, gw_secret)
            self._pod_created_at[pod_name] = time.time()

            # R1-H2 + L2: Poll until Running + Ready=True + valid status.podIP AND audit pod security!
            ready_pod = self._wait_persistent_pod_ready_sync(pod_name, pod_uid)
            audit_errs = audit_warm_pod_security(
                ready_pod,
                self.label_prefix,
                expected_image=self.pod_config.image,
                expected_spiffe_helper_image=self.pod_config.spiffe_helper_image or None,
                expected_uid=pod_uid,
                allow_claimed=True,
            )
            if audit_errs:
                raise RuntimeError(f"persistent pod {pod_name!r} failed security audit: {', '.join(audit_errs)}")
            ip, port = self._extract_pod_endpoint(ready_pod, pod_name)
            self._pod_endpoints[pod_name] = (ip, port, pod_secret)
            self._pod_identities[pod_name] = (owner_sub_hash, session_id)
            if gw_secret_name and gw_secret:
                gw_port = self._extract_gateway_control_port(ready_pod)
                self._pod_gw_endpoints[pod_name] = (ip, gw_port, gw_secret)

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            work_path = Path(self.pod_config.work_dir or "/work")
            return (
                SlotHandle(
                    slot_id=pod_name,
                    backend=self.backend_name,
                    root_dir=Path("/home/nonroot"),
                    home_dir=Path("/home/nonroot"),
                    workspace_dir=work_path,
                    tmp_dir=Path("/tmp"),
                    socket_path=None,
                    created_at=time.time(),
                    owner_sub_hash=owner_sub_hash,
                    session_id=session_id,
                    claimed_at=time.time(),
                    pod_name=pod_name,
                    namespace=self.namespace,
                ),
                False,
                latency_ms,
            )
        except Exception:
            detached = True
            if pod_created:
                detached = False
                try:
                    self._delete_pod_and_secret_sync(pod_name, secret_name)
                    self._wait_pod_deleted_sync(pod_name)
                    detached = True
                except Exception:  # noqa: BLE001
                    detached = False
            if detached:
                with self._persistent_lock:
                    if self._active_persistent_owner_pods.get(owner_sub_hash) == pod_name:
                        self._active_persistent_owner_pods.pop(owner_sub_hash, None)
            self._pod_claimed_at.pop(pod_name, None)
            raise
        finally:
            self._in_flight_claims.discard(pod_name)

    async def claim_slot(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        if self.pvc_manager is not None:
            return await asyncio.to_thread(self._create_persistent_user_pod_sync, owner_sub_hash, session_id)
        slot: SlotHandle | None = None
        try:
            slot, warm_hit, latency_ms = await asyncio.to_thread(self._claim_pod_sync, owner_sub_hash, session_id)
            return slot, warm_hit, latency_ms
        finally:
            if slot is not None and slot.pod_name:
                self._in_flight_claims.discard(slot.pod_name)
            self._schedule_replenish()

    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
    ) -> tuple[SlotHandle, bool, float]:
        if self.pvc_manager is not None:
            # R1-M3: Delete old pod and wait for 404 (clean RWO detach) while preserving work-<owner-sub-hash> PVC!
            t0 = time.perf_counter()
            if old_slot.pod_name:
                await asyncio.to_thread(self._delete_owned_pod_sync, old_slot.pod_name, owner_sub_hash)
                await asyncio.to_thread(self._wait_pod_deleted_sync, old_slot.pod_name)
            new_slot, warm_hit, _ms = await asyncio.to_thread(
                self._create_persistent_user_pod_sync, owner_sub_hash, session_id
            )
            return new_slot, warm_hit, round((time.perf_counter() - t0) * 1000.0, 2)
        t0 = time.perf_counter()
        new_slot: SlotHandle | None = None
        try:
            new_slot, warm_hit, _claim_ms = await asyncio.to_thread(
                self._claim_pod_sync, owner_sub_hash, session_id
            )
            if old_slot.pod_name:
                try:
                    await asyncio.to_thread(self._delete_owned_pod_sync, old_slot.pod_name, owner_sub_hash)
                except Exception:
                    if new_slot.pod_name:
                        try:
                            await asyncio.to_thread(self._delete_owned_pod_sync, new_slot.pod_name, owner_sub_hash)
                        except Exception:  # noqa: BLE001
                            pass
                    raise
            total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return new_slot, warm_hit, total_ms
        finally:
            if new_slot is not None and new_slot.pod_name:
                self._in_flight_claims.discard(new_slot.pod_name)
            self._schedule_replenish()

    async def destroy_slot(self, slot: SlotHandle) -> None:
        if slot.pod_name and slot.owner_sub_hash:
            await asyncio.to_thread(self._delete_owned_pod_sync, slot.pod_name, slot.owner_sub_hash)
            if self.pvc_manager is not None:
                await asyncio.to_thread(self._wait_pod_deleted_sync, slot.pod_name)

    def has_gateway_control_endpoint(self, slot: SlotHandle) -> bool:
        pod_name = slot.pod_name or slot.slot_id
        return pod_name in self._pod_gw_endpoints

    def _push_delegated_actor_sync(self, slot: SlotHandle, assertion: str, exp_ts: int) -> None:
        pod_name = slot.pod_name or slot.slot_id
        ep = self._pod_gw_endpoints.get(pod_name)
        if ep is None or not slot.owner_sub_hash or not slot.session_id:
            return
        pod_ip, gw_port, gw_secret = ep
        route = "/_control/delegated-actor"
        body = json.dumps({"assertion": assertion, "exp": int(exp_ts)}, separators=(",", ":")).encode("utf-8")
        ts_str = str(int(time.time()))
        nonce = secrets.token_hex(16)
        if compute_gateway_control_signature is None:
            raise RuntimeError("desktop gateway_bridge module is required for delegated actor control push")
        sig = compute_gateway_control_signature(
            gw_secret, ts_str, nonce, slot.session_id, slot.owner_sub_hash, route, body
        )
        host_fmt = f"[{pod_ip}]" if ":" in pod_ip else pod_ip
        req = Request(
            f"http://{host_fmt}:{gw_port}{route}",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Nexus-Gw-Timestamp": ts_str,
                "X-Nexus-Gw-Nonce": nonce,
                "X-Nexus-Gw-Signature": sig,
                "X-Nexus-Session-Id": slot.session_id,
                "X-Nexus-Owner-Hash": slot.owner_sub_hash,
            },
            method="POST",
        )
        opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        with opener.open(req, timeout=5.0) as resp:
            if int(resp.status) != 200:
                raise RuntimeError(f"gateway-bridge rejected delegated actor update (HTTP {resp.status})")

    async def push_delegated_actor(self, slot: SlotHandle, assertion: str, exp_ts: int) -> None:
        """Pushes a broker-signed `X-Nexus-Delegated-Actor` (`human: false`) to the pod's `gateway-bridge`."""
        await asyncio.to_thread(self._push_delegated_actor_sync, slot, assertion, exp_ts)

    async def proxy_tab_gateway_request(
        self,
        slot: SlotHandle,
        *,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        emit_chunk: Callable[[bytes], Awaitable[bool]],
    ) -> None:
        """Relays a validated, `Authorization`-stripped `codexMode: tab` request to the pod's `gateway-bridge`."""
        pod_name = slot.pod_name or slot.slot_id
        ep = self._pod_gw_endpoints.get(pod_name)
        if ep is None or not slot.owner_sub_hash or not slot.session_id:
            raise RuntimeError(f"no gateway-bridge control endpoint registered for pod {pod_name!r}")
        pod_ip, gw_port, gw_secret = ep
        route = "/_control/proxy"
        payload_bytes = json.dumps(
            {
                "path": path,
                "headers": dict(headers),
                "body_b64": base64.b64encode(body).decode("ascii"),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        ts_str = str(int(time.time()))
        nonce = secrets.token_hex(16)
        if compute_gateway_control_signature is None:
            raise RuntimeError("desktop gateway_bridge module is required for tab gateway proxy")
        sig = compute_gateway_control_signature(
            gw_secret, ts_str, nonce, slot.session_id, slot.owner_sub_hash, route, payload_bytes
        )
        reader, writer = await asyncio.wait_for(asyncio.open_connection(pod_ip, gw_port), timeout=10.0)
        try:
            host_fmt = f"[{pod_ip}]" if ":" in pod_ip else pod_ip
            req_head = (
                f"POST {route} HTTP/1.1\r\n"
                f"Host: {host_fmt}:{gw_port}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(payload_bytes)}\r\n"
                f"X-Nexus-Gw-Timestamp: {ts_str}\r\n"
                f"X-Nexus-Gw-Nonce: {nonce}\r\n"
                f"X-Nexus-Gw-Signature: {sig}\r\n"
                f"X-Nexus-Session-Id: {slot.session_id}\r\n"
                f"X-Nexus-Owner-Hash: {slot.owner_sub_hash}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req_head + payload_bytes)
            await writer.drain()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=300.0)
                if not chunk:
                    break
                ok = await emit_chunk(chunk)
                if not ok:
                    break
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    def _post_agent_control_sync(
        self,
        slot: SlotHandle,
        route: str,
        payload: Mapping[str, Any],
        *,
        expected_statuses: tuple[int, ...] = (200,),
    ) -> int:
        pod_name = slot.pod_name or slot.slot_id
        ep = self._pod_endpoints.get(pod_name)
        if ep is None or not slot.owner_sub_hash or not slot.session_id:
            raise RuntimeError(f"no session-agent endpoint registered for pod {pod_name!r}")
        pod_ip, port, pod_secret = ep
        body = json.dumps(dict(payload), separators=(",", ":")).encode("utf-8")
        ts_str = str(int(time.time()))
        nonce = secrets.token_hex(16)
        sig = compute_agent_signature(
            pod_secret,
            ts_str,
            nonce,
            slot.session_id,
            slot.owner_sub_hash,
            channel="control",
            route=route,
            body=body,
        )
        host_fmt = f"[{pod_ip}]" if ":" in pod_ip else pod_ip
        req = Request(
            f"http://{host_fmt}:{port}{route}",
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Nexus-Agent-Timestamp": ts_str,
                "X-Nexus-Agent-Nonce": nonce,
                "X-Nexus-Agent-Signature": sig,
                "X-Nexus-Session-Id": slot.session_id,
                "X-Nexus-Owner-Hash": slot.owner_sub_hash,
            },
            method="POST",
        )
        opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        with opener.open(req, timeout=5.0) as resp:
            code = int(resp.status)
            if code not in expected_statuses:
                raise RuntimeError(f"session-agent rejected {route} (HTTP {code})")
            return code

    async def push_session_context(
        self,
        slot: SlotHandle,
        *,
        git_identity: Mapping[str, str] | None,
    ) -> None:
        """Pushes verified `GIT_AUTHOR_*` identity unidirectionally to the claimed `session-agent` on TCP 7682."""
        payload: dict[str, Any] = {}
        if git_identity:
            payload["git_identity"] = dict(git_identity)
        await asyncio.to_thread(self._post_agent_control_sync, slot, "/session-context", payload)

    async def push_git_push_grant(
        self,
        slot: SlotHandle,
        *,
        grant_id: str,
        repository: str,
        credential_secret: str,
        credential_username: str,
        scope: str,
        ttl_seconds: int,
    ) -> None:
        """Pushes a human-confirmed short-lived Git push grant unidirectionally to `session-agent` on TCP 7682 (R2-C1)."""
        payload = {
            "grant_id": grant_id,
            "repository": repository,
            "credential_secret": credential_secret,
            "credential_username": credential_username,
            "scope": scope,
            "human_confirmed": True,
            "ttl_seconds": int(ttl_seconds),
        }
        await asyncio.to_thread(
            self._post_agent_control_sync,
            slot,
            "/git-push-grant",
            payload,
            expected_statuses=(200, 201),
        )

    async def revoke_git_push_grant(
        self,
        slot: SlotHandle,
        *,
        grant_id: str | None = None,
        revoke_all: bool = False,
    ) -> None:
        """Revokes one or all Git push grants unidirectionally on `session-agent` on TCP 7682 (R2-C1)."""
        payload: dict[str, Any] = {"revoke_all": True} if revoke_all else {"grant_id": str(grant_id or "")}
        try:
            await asyncio.to_thread(
                self._post_agent_control_sync,
                slot,
                "/git-push-grant/revoke",
                payload,
                expected_statuses=(200, 404),
            )
        except HTTPError as err:
            if int(err.code) == 404:
                return
            raise

    async def attach_client(
        self,
        slot: SlotHandle,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
        cols: int = DEFAULT_COLS,
        rows: int = DEFAULT_ROWS,
    ) -> ClientAttachment:
        pod_name = slot.pod_name or slot.slot_id
        endpoint = self._pod_endpoints.get(pod_name)
        if endpoint is None:
            raise RuntimeError(f"no endpoint registered for claimed pod {pod_name!r}")
        if not slot.owner_sub_hash or not slot.session_id:
            raise RuntimeError("cannot attach to unclaimed pod slot")
        pod_ip, port, pod_secret = endpoint
        ts_str = str(int(time.time()))
        nonce = secrets.token_hex(16)
        sig = compute_agent_signature(pod_secret, ts_str, nonce, slot.session_id, slot.owner_sub_hash)
        headers = {
            "X-Nexus-Agent-Timestamp": ts_str,
            "X-Nexus-Agent-Nonce": nonce,
            "X-Nexus-Agent-Signature": sig,
            "X-Nexus-Session-Id": slot.session_id,
            "X-Nexus-Owner-Hash": slot.owner_sub_hash,
        }
        ws_client = await AsyncWebSocketClient.connect(
            pod_ip,
            port,
            "/pty",
            use_tls=False,
            headers=headers,
            timeout=10.0,
        )
        att = _K8sWebSocketProxyAttachment(ws_client, on_output, on_exit)
        await att.resize(cols, rows)
        return att

    async def open_desktop_channel(self, slot: SlotHandle, channel: str) -> AsyncWebSocketClient:
        if channel not in ("exec", "9p"):
            raise ValueError(f"unsupported desktop agent channel {channel!r}")
        pod_name = slot.pod_name or slot.slot_id
        endpoint = self._pod_endpoints.get(pod_name)
        if endpoint is None:
            raise RuntimeError(f"no endpoint registered for claimed pod {pod_name!r}")
        if not slot.owner_sub_hash or not slot.session_id:
            raise RuntimeError("cannot open desktop channel on unclaimed pod slot")
        pod_ip, port, pod_secret = endpoint
        ts_str = str(int(time.time()))
        nonce = secrets.token_hex(16)
        sig = compute_agent_signature(
            pod_secret, ts_str, nonce, slot.session_id, slot.owner_sub_hash, channel=channel
        )
        headers = {
            "X-Nexus-Agent-Timestamp": ts_str,
            "X-Nexus-Agent-Nonce": nonce,
            "X-Nexus-Agent-Signature": sig,
            "X-Nexus-Session-Id": slot.session_id,
            "X-Nexus-Owner-Hash": slot.owner_sub_hash,
        }
        return await AsyncWebSocketClient.connect(
            pod_ip,
            port,
            f"/{channel}",
            use_tls=False,
            headers=headers,
            timeout=10.0,
        )

    def _count_ready_warm_pods_sync(self) -> int:
        if self._shutting_down or self.warm_pool_size <= 0:
            self._last_ready_count = 0
            return 0
        warm_pods = self._list_session_pods_sync(f"{self.label_prefix}/warm-pool=ready")
        ready = 0
        for pod in warm_pods:
            meta = pod.get("metadata") or {}
            pod_name = str(meta.get("name") or "")
            owned = self._owned_pods.get(pod_name)
            if owned is None or str(meta.get("uid") or "") != owned[0]:
                continue
            if meta.get("deletionTimestamp"):
                continue
            if not audit_warm_pod_security(
                pod,
                self.label_prefix,
                expected_image=self.pod_config.image,
                expected_spiffe_helper_image=self.pod_config.spiffe_helper_image or None,
                expected_uid=owned[0],
            ):
                ready += 1
        self._last_ready_count = ready
        return ready

    async def refresh_pool_telemetry(self) -> dict[str, object]:
        if (time.monotonic() - self._pool_refreshed_at) < self._pool_refresh_ttl_seconds:
            return self.pool_telemetry()
        async with self._pool_refresh_lock:
            if (time.monotonic() - self._pool_refreshed_at) >= self._pool_refresh_ttl_seconds:
                try:
                    await asyncio.to_thread(self._count_ready_warm_pods_sync)
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    self._pool_refreshed_at = time.monotonic()
        return self.pool_telemetry()

    def pool_telemetry(self) -> dict[str, object]:
        avg_ms = (
            round(sum(self._claim_latencies_ms) / len(self._claim_latencies_ms), 2)
            if self._claim_latencies_ms
            else 0.0
        )
        return {
            "backend": self.backend_name,
            "namespace": self.namespace,
            "warm_pool_size": self.warm_pool_size,
            "warm_ready": self._last_ready_count,
            "warm_provisioning": max(0, self.warm_pool_size - self._last_ready_count),
            "avg_claim_ms": avg_ms,
        }
