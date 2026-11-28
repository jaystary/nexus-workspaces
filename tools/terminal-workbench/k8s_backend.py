# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Cluster-grade Kubernetes warm-pool backend: broker-owned per-pod Secret provisioning,
optimistic resourceVersion claiming, strict restricted-PSS audit, and live WS PTY proxying.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import time
from typing import Any, Callable, Protocol
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

try:
    from backends import ClientAttachment, DEFAULT_COLS, DEFAULT_ROWS, RuntimeBackend, SlotHandle
    from session_agent import AGENT_DEFAULT_PORT, compute_agent_signature
    from ws_protocol import AsyncWebSocketClient, OP_BINARY, WebSocketClosed, WebSocketError
except ImportError:
    from .backends import ClientAttachment, DEFAULT_COLS, DEFAULT_ROWS, RuntimeBackend, SlotHandle
    from .session_agent import AGENT_DEFAULT_PORT, compute_agent_signature
    from .ws_protocol import AsyncWebSocketClient, OP_BINARY, WebSocketClosed, WebSocketError

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
AGENT_SECRET_MOUNT_DIR = "/var/run/nexus-agent"
AGENT_SECRET_FILE = f"{AGENT_SECRET_MOUNT_DIR}/secret"
DEFAULT_ACTIVE_DEADLINE_SECONDS = 28800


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
        errs.append(f"{kind_label} {cname} image does not match pinned session_image")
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


def audit_warm_pod_security(
    pod: dict[str, Any],
    label_prefix: str = "nexus.workspace",
    *,
    expected_image: str | None = None,
    expected_uid: str | None = None,
) -> list[str]:
    """Fail-closed security audit verifying provenance, lifecycle readiness, and restricted PSS (C1/H6)."""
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

    containers = spec.get("containers") or []
    if not containers:
        errors.append("pod has no containers")
    for container in containers:
        errors.extend(
            _audit_container_security(
                container, "container", expected_image=expected_image, pod_seccomp_ok=pod_seccomp_ok
            )
        )
    for init_c in spec.get("initContainers") or []:
        errors.extend(
            _audit_container_security(
                init_c, "initContainer", expected_image=expected_image, pod_seccomp_ok=pod_seccomp_ok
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
) -> dict[str, Any]:
    """Builds a restricted-PSS warm session Pod manifest mounting its per-pod 0440 Secret (zero env secrets).

    Note: kubelet mounts Secret volumes owned by `root:fsGroup` (`root:65532`); explicit `defaultMode: 0o440`
    (288) ensures UID 65532 reads the unique per-pod secret cleanly without relying on group-override quirks.
    """
    image = pod_config.image
    if not DIGEST_PIN_RE.search(image) or image.endswith("@sha256:" + ("0" * 64)):
        raise ValueError(f"session pod image must carry a non-zero @sha256 digest pin: {image!r}")
    if pod_config.task_label == "betrieb":
        raise ValueError("session pod task_label must not be 'betrieb' (reserved for layer-owned pods under A5)")
    if not (0 <= pod_config.termination_grace_period_seconds <= 30):
        raise ValueError("terminationGracePeriodSeconds must be 0..30 (A7)")

    labels: dict[str, str] = {
        "component": "terminal-session",
        "app.kubernetes.io/name": "terminal-session",
        "app.kubernetes.io/component": "terminal-session",
        f"{label_prefix}/warm-pool": "ready",
    }
    if pod_config.task_label:
        labels[f"{label_prefix}/task"] = pod_config.task_label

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
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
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
    if pod_config.work_dir:
        wdir = pod_config.work_dir.rstrip("/") or "/"
        if (
            not wdir.startswith("/")
            or ".." in wdir.split("/")
            or wdir in {"/", "/tmp", "/home/nonroot", AGENT_SECRET_MOUNT_DIR}
        ):
            raise ValueError(f"invalid sessionPod.workDir {pod_config.work_dir!r}")
        spec["containers"][0]["args"].extend(["--work-dir", wdir])
        spec["containers"][0]["volumeMounts"].append({"name": "work-scratch", "mountPath": wdir})
        spec["volumes"].append(
            {"name": "work-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": pod_config.scratch_size_limit}}
        )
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
    """Sole manager of per-Stream warm session pods: creates per-pod Secret-backed pods, verifies
    broker provenance (pod name + UID + pinned image), claims atomically via resourceVersion PATCH,
    cleans orphans on startup/shutdown, and proxies PTY WebSockets to `ws://<podIP>:7682/pty`."""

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
        transport: K8sTransport | None = None,
    ) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace) or namespace == "kube-system":
            raise ValueError(f"invalid terminal.namespace {namespace!r}")
        if not pod_config.image or not DIGEST_PIN_RE.search(pod_config.image):
            raise ValueError("k8s backend requires a digest-pinned session pod image")
        self.namespace = namespace
        self.pod_config = pod_config
        self.label_prefix = label_prefix
        self.warm_pool_size = max(0, int(warm_pool_size))
        self.warm_pod_max_age_seconds = (
            float(warm_pod_max_age_seconds)
            if warm_pod_max_age_seconds is not None
            else max(60.0, float(pod_config.active_deadline_seconds) / 2.0)
        )
        self.claimed_orphan_grace_seconds = max(0.0, float(claimed_orphan_grace_seconds))
        self._pool_refresh_ttl_seconds = max(0.0, float(pool_refresh_ttl_seconds))
        self._pool_refreshed_at = float("-inf")
        self._pool_refresh_lock = asyncio.Lock()
        self._transport: K8sTransport = transport if transport is not None else InClusterK8sTransport()
        self._claim_latencies_ms: deque[float] = deque(maxlen=64)
        self._last_ready_count = 0
        # Provenance map of ONLY pods created by THIS broker instance: pod_name -> (pod_uid, secret_name, pod_secret)
        self._owned_pods: dict[str, tuple[str, str, str]] = {}
        self._pod_created_at: dict[str, float] = {}
        self._pod_claimed_at: dict[str, float] = {}
        self._in_flight_claims: set[str] = set()
        # Active claimed pod endpoints: pod_name -> (pod_ip, port, pod_secret)
        self._pod_endpoints: dict[str, tuple[str, int, str]] = {}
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
        self._owned_pods.pop(pod_name, None)
        self._pod_created_at.pop(pod_name, None)
        self._pod_claimed_at.pop(pod_name, None)
        self._pod_endpoints.pop(pod_name, None)

    def _cleanup_orphans_sync(self) -> int:
        """Deletes any stale `component=terminal-session` pods left behind by a prior broker instance (H4)."""
        existing = self._list_session_pods_sync()
        cleaned = 0
        for pod in existing:
            meta = pod.get("metadata") or {}
            pod_name = str(meta.get("name") or "")
            if not pod_name or pod_name in self._owned_pods:
                continue
            try:
                self._delete_pod_and_secret_sync(pod_name)
                cleaned += 1
            except Exception:  # noqa: BLE001
                pass
        return cleaned

    def _create_warm_pod_sync(self) -> tuple[str, str]:
        pod_name = f"term-warm-{secrets.token_hex(4)}"
        secret_name = f"{pod_name}-secret"
        pod_secret = secrets.token_hex(32)
        pod_manifest = build_warm_pod_manifest(
            pod_name=pod_name,
            namespace=self.namespace,
            secret_name=secret_name,
            pod_config=self.pod_config,
            label_prefix=self.label_prefix,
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
            # Fail closed: never trust a pod without a server-assigned UID for provenance & ownerRef.
            try:
                self._delete_pod_and_secret_sync(pod_name, secret_name)
            except Exception:  # noqa: BLE001
                pass
            raise RuntimeError(f"created warm pod {pod_name!r} returned empty metadata.uid")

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
            try:
                self._delete_pod_and_secret_sync(pod_name, secret_name)
            except Exception:  # noqa: BLE001
                pass
            raise K8sApiError(sec_status, str(sec_resp.get("message", f"failed to create secret {secret_name}")))

        self._owned_pods[pod_name] = (pod_uid, secret_name, pod_secret)
        self._pod_created_at[pod_name] = time.time()
        return pod_name, pod_uid

    def _ensure_warm_pods_sync(self) -> int:
        """Reconciles warm-pool pods: reaps Failed/Succeeded pods, recycles aged idle warm pods
        before activeDeadlineSeconds cliff, counts Pending+Running owned warm pods, and refreshes
        readiness telemetry (H6 / R2-H1)."""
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
            # Clean up Failed/Succeeded warm pods so they never leak or wedge the warm pool.
            if phase in ("Failed", "Succeeded"):
                try:
                    self._delete_pod_and_secret_sync(pod_name)
                except Exception:  # noqa: BLE001
                    pass
                continue
            # Ignore foreign pods not created by this broker (never count or claim them — C1).
            owned = self._owned_pods.get(pod_name)
            if owned is None or str(meta.get("uid") or "") != owned[0]:
                continue
            if meta.get("deletionTimestamp"):
                continue
            # R2-H1: Proactively recycle idle warm pods older than warm_pod_max_age_seconds
            # so a user never claims a pod minutes away from its activeDeadlineSeconds kill.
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
        """Reaps leaked claimed pods absent from active broker sessions + reconciles warm pool (R2-H1/R3-M1)."""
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
                # R3-M1: Compare against snapshot_at (captured before waiting on _replenish_lock)
                # so any pod claimed after active_slot_ids was snapshotted has negative elapsed time
                # and can never be deleted by a stale snapshot.
                if (snapshot_at - claimed_at) < self.claimed_orphan_grace_seconds:
                    continue
                try:
                    self._delete_pod_and_secret_sync(pod_name, owned[1])
                except Exception:  # noqa: BLE001
                    pass
        return self._ensure_warm_pods_sync()

    def _schedule_replenish(self) -> None:
        """Serialized single-inflight replenishment with re-loop flag preventing dropped triggers (H6/R2-H1)."""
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

            # C1: Strictly refuse any foreign pod not created by THIS broker instance + exact UID!
            owned = self._owned_pods.get(pod_name)
            if owned is None:
                audit_failures.append(f"{pod_name}: foreign pod not owned by this broker")
                continue
            expected_uid, _secret_name, pod_secret = owned
            errs = audit_warm_pod_security(
                pod,
                self.label_prefix,
                expected_image=self.pod_config.image,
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
            # R3-M1: Mark in-flight & timestamp BEFORE sending PATCH so a concurrent reconcile
            # seeing the PATCHed label before HTTP response returns cannot treat the pod as an orphan.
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

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._claim_latencies_ms.append(latency_ms)
            self._last_ready_count = max(0, self._last_ready_count - 1)
            slot = SlotHandle(
                slot_id=pod_name,
                backend=self.backend_name,
                root_dir=Path("/home/nonroot"),
                home_dir=Path("/home/nonroot"),
                workspace_dir=Path("/home/nonroot/workspace"),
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
            self._pod_endpoints.pop(pod_name, None)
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

    async def check_ready(self) -> bool:
        """Actively checks Kubernetes API reachability for `/readyz` (M6)."""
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
        # H4: Reap orphaned session pods from prior broker instances before seeding fresh warm pool.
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
        # H4: Delete all owned warm/claimed pods + secrets in parallel with bounded timeout.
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
        """Periodic reconciliation reaping failed/aged warm pods and leaked claimed pods (R2-H1/R3-M1)."""
        snap_ts = time.time() if snapshot_at is None else float(snapshot_at)
        async with self._replenish_lock:
            if self._shutting_down:
                return
            await asyncio.to_thread(self._reconcile_sync, active_slot_ids, snap_ts)

    async def claim_slot(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        slot: SlotHandle | None = None
        try:
            slot, warm_hit, latency_ms = await asyncio.to_thread(self._claim_pod_sync, owner_sub_hash, session_id)
            return slot, warm_hit, latency_ms
        finally:
            if slot is not None and slot.pod_name:
                self._in_flight_claims.discard(slot.pod_name)
            # R2-H1: Always schedule replenish (even on empty/Failed pool errors) so pool never wedges.
            self._schedule_replenish()

    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
    ) -> tuple[SlotHandle, bool, float]:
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
                    # M3: Clean up newly claimed pod so reset failure never leaks an orphan pod.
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
            # R2-H1: Always schedule replenish on both success and failure.
            self._schedule_replenish()

    async def destroy_slot(self, slot: SlotHandle) -> None:
        if slot.pod_name and slot.owner_sub_hash:
            await asyncio.to_thread(self._delete_owned_pod_sync, slot.pod_name, slot.owner_sub_hash)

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
        """Opens an authenticated per-pod HMAC WebSocket channel (`exec` or `9p`) strictly to the caller's own pod."""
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
        """Read-only live count of broker-owned compliant Running/Ready warm pods for `/api/pool`."""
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
                expected_uid=owned[0],
            ):
                ready += 1
        self._last_ready_count = ready
        return ready

    async def refresh_pool_telemetry(self) -> dict[str, object]:
        # Coalesce concurrent `/api/pool` polls under a single-flight lock + 1s TTL so open UI tabs
        # or authenticated bursts cannot starve the default thread pool or K8s API rate limits.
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
