# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Cluster-grade Kubernetes warm-pool pod backend with optimistic resourceVersion claiming and live WS PTY proxying."""

from __future__ import annotations

import asyncio
from collections import deque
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
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {"message": raw}
            except json.JSONDecodeError:
                parsed = {"message": raw}
            return err.code, parsed


def audit_warm_pod_security(pod: dict[str, Any], label_prefix: str) -> list[str]:
    """Fail-closed security audit verifying a warm pod meets restricted PSS and carries zero prior owner."""
    errors: list[str] = []
    meta = pod.get("metadata") or {}
    labels = meta.get("labels") or {}
    spec = pod.get("spec") or {}
    status = pod.get("status") or {}

    if labels.get(f"{label_prefix}/warm-pool") != "ready":
        errors.append("pod is not labelled warm-pool=ready")
    if labels.get(f"{label_prefix}/owner-sub-hash"):
        errors.append("pod already carries an owner-sub-hash label")
    if spec.get("automountServiceAccountToken") is not False:
        errors.append("pod must set automountServiceAccountToken=false")
    if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
        errors.append("pod must disable hostNetwork, hostPID, and hostIPC")

    pod_sc = spec.get("securityContext") or {}
    if pod_sc.get("runAsNonRoot") is not True:
        errors.append("pod securityContext must set runAsNonRoot=true")

    containers = spec.get("containers") or []
    if not containers:
        errors.append("pod has no containers")
    for container in containers:
        cname = container.get("name", "<unnamed>")
        sc = container.get("securityContext") or {}
        if sc.get("readOnlyRootFilesystem") is not True:
            errors.append(f"container {cname} must set readOnlyRootFilesystem=true")
        if sc.get("allowPrivilegeEscalation") is not False:
            errors.append(f"container {cname} must set allowPrivilegeEscalation=false")
        caps = (sc.get("capabilities") or {}).get("drop") or []
        if "ALL" not in caps:
            errors.append(f"container {cname} must drop ALL capabilities")

    if status.get("phase") not in (None, "Running"):
        errors.append(f"pod phase is {status.get('phase')!r}, expected Running")
    if status and not str(status.get("podIP") or "").strip():
        errors.append("pod has no status.podIP assigned yet")
    for cond in status.get("conditions") or []:
        if cond.get("type") == "Ready" and cond.get("status") != "True":
            errors.append("pod Ready condition is not True")
    return errors


def build_warm_pod_manifest(
    *,
    pod_name: str,
    namespace: str,
    image: str,
    agent_secret: str,
    label_prefix: str = "nexus.workspace",
    agent_port: int = AGENT_DEFAULT_PORT,
    service_account_name: str = "terminal-session",
    runtime_class_name: str | None = None,
    task_label: str | None = None,
    node_selector: dict[str, str] | None = None,
    cpu_request: str = "100m",
    memory_request: str = "256Mi",
    cpu_limit: str = "1000m",
    memory_limit: str = "1Gi",
    scratch_size_limit: str = "512Mi",
) -> dict[str, Any]:
    """Builds a restricted-PSS warm session Pod manifest carrying zero user data or K8s credentials."""
    if not DIGEST_PIN_RE.search(image) or image.endswith("@sha256:" + ("0" * 64)):
        raise ValueError(f"session pod image must carry a non-zero @sha256 digest pin: {image!r}")
    if task_label == "betrieb":
        raise ValueError("session pod task_label must not be 'betrieb' (reserved for layer-owned pods under A5)")
    labels: dict[str, str] = {
        "component": "terminal-session",
        "app.kubernetes.io/name": "terminal-session",
        "app.kubernetes.io/component": "terminal-session",
        f"{label_prefix}/warm-pool": "ready",
    }
    if task_label:
        labels[f"{label_prefix}/task"] = task_label

    spec: dict[str, Any] = {
        "serviceAccountName": service_account_name,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 15,
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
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
                "imagePullPolicy": "IfNotPresent",
                "command": ["python3", "/opt/terminal-workbench/session_agent.py"],
                "args": ["--host", "0.0.0.0", "--port", str(agent_port), "--scratch-dir", "/tmp/sandbox"],
                "ports": [{"name": "pty", "containerPort": agent_port, "protocol": "TCP"}],
                "env": [
                    {"name": "HOME", "value": "/home/nonroot"},
                    {"name": "TMPDIR", "value": "/tmp"},
                    {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
                    {"name": "NEXUS_AGENT_SECRET", "value": agent_secret},
                ],
                "securityContext": {
                    "runAsNonRoot": True,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "resources": {
                    "requests": {
                        "cpu": cpu_request,
                        "memory": memory_request,
                        "ephemeral-storage": "64Mi",
                    },
                    "limits": {
                        "cpu": cpu_limit,
                        "memory": memory_limit,
                        "ephemeral-storage": "256Mi",
                    },
                },
                "readinessProbe": {
                    "httpGet": {"path": "/healthz", "port": "pty"},
                    "initialDelaySeconds": 1,
                    "periodSeconds": 3,
                },
                "volumeMounts": [
                    {"name": "home-scratch", "mountPath": "/home/nonroot"},
                    {"name": "tmp-scratch", "mountPath": "/tmp"},
                ],
            }
        ],
        "volumes": [
            {"name": "home-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": scratch_size_limit}},
            {"name": "tmp-scratch", "emptyDir": {"medium": "Memory", "sizeLimit": scratch_size_limit}},
        ],
    }
    if runtime_class_name:
        spec["runtimeClassName"] = runtime_class_name
    if node_selector:
        spec["nodeSelector"] = dict(node_selector)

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
    """Claims pre-booted warm-pool pods in `terminal.namespace` via optimistic resourceVersion label patch
    and proxies PTY WebSockets directly to `ws://<podIP>:7682/pty` with per-pod HMAC-SHA256 headers."""

    backend_name = "k8s"

    def __init__(
        self,
        *,
        namespace: str,
        label_prefix: str = "nexus.workspace",
        warm_pool_size: int = 3,
        agent_port: int = AGENT_DEFAULT_PORT,
        session_image: str | None = None,
        runtime_class_name: str | None = None,
        task_label: str | None = None,
        node_selector: dict[str, str] | None = None,
        manage_warm_pods: bool = False,
        default_agent_secret: str | None = None,
        transport: K8sTransport | None = None,
    ) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace) or namespace == "kube-system":
            raise ValueError(f"invalid terminal.namespace {namespace!r}")
        self.namespace = namespace
        self.label_prefix = label_prefix
        self.warm_pool_size = max(0, int(warm_pool_size))
        self.agent_port = int(agent_port)
        self.session_image = session_image
        self.runtime_class_name = runtime_class_name
        self.task_label = task_label
        self.node_selector = dict(node_selector) if node_selector else None
        self.manage_warm_pods = manage_warm_pods
        self._default_agent_secret = default_agent_secret or os.environ.get("NEXUS_DEFAULT_AGENT_SECRET")
        self._transport: K8sTransport = transport if transport is not None else InClusterK8sTransport()
        self._claim_latencies_ms: deque[float] = deque(maxlen=64)
        self._last_ready_count = 0
        self._pod_endpoints: dict[str, tuple[str, int, str]] = {}  # pod_name -> (pod_ip, port, secret)
        self._pod_secrets: dict[str, str] = {}
        self._bg_tasks: set[asyncio.Task[None]] = set()
        self._shutting_down = False

    def _extract_pod_secret(self, pod: dict[str, Any], pod_name: str) -> str:
        if pod_name in self._pod_secrets:
            return self._pod_secrets[pod_name]
        for container in (pod.get("spec") or {}).get("containers") or []:
            for env_item in container.get("env") or []:
                if env_item.get("name") == "NEXUS_AGENT_SECRET" and isinstance(env_item.get("value"), str):
                    val = env_item["value"].strip()
                    if val:
                        return val
        if self._default_agent_secret:
            return self._default_agent_secret
        raise RuntimeError(f"cannot determine per-pod agent secret for pod {pod_name!r}")

    def _extract_pod_endpoint(self, pod: dict[str, Any], pod_name: str) -> tuple[str, int]:
        pod_ip = str((pod.get("status") or {}).get("podIP") or "").strip()
        if not pod_ip:
            raise RuntimeError(f"claimed pod {pod_name!r} has no status.podIP")
        annotations = (pod.get("metadata") or {}).get("annotations") or {}
        raw_port = annotations.get(f"{self.label_prefix}/agent-port")
        port = int(raw_port) if raw_port is not None else self.agent_port
        return pod_ip, port

    def _list_ready_pods_sync(self) -> list[dict[str, Any]]:
        selector = f"component=terminal-session,{self.label_prefix}/warm-pool=ready"
        qs = urlencode({"labelSelector": selector})
        status, data = self._transport.request("GET", f"/api/v1/namespaces/{quote(self.namespace)}/pods?{qs}")
        if status != 200:
            raise K8sApiError(status, str(data.get("message", "failed to list warm pods")))
        items = data.get("items") or []
        if not isinstance(items, list):
            return []
        self._last_ready_count = len(items)
        return items

    def _ensure_warm_pods_sync(self) -> int:
        """Spawns replacement warm-pool pods via Kubernetes API when broker manages warm pods directly."""
        if not self.manage_warm_pods or self.warm_pool_size <= 0 or not self.session_image:
            return 0
        ready = self._list_ready_pods_sync()
        compliant_ready = [p for p in ready if not audit_warm_pod_security(p, self.label_prefix)]
        deficit = self.warm_pool_size - len(compliant_ready)
        created = 0
        for _ in range(max(0, deficit)):
            pod_name = f"term-warm-{secrets.token_hex(4)}"
            pod_secret = secrets.token_hex(32)
            manifest = build_warm_pod_manifest(
                pod_name=pod_name,
                namespace=self.namespace,
                image=self.session_image,
                agent_secret=pod_secret,
                label_prefix=self.label_prefix,
                agent_port=self.agent_port,
                runtime_class_name=self.runtime_class_name,
                task_label=self.task_label,
                node_selector=self.node_selector,
            )
            status, resp = self._transport.request(
                "POST",
                f"/api/v1/namespaces/{quote(self.namespace)}/pods",
                body=manifest,
            )
            if status in (200, 201):
                self._pod_secrets[pod_name] = pod_secret
                created += 1
        if created:
            self._last_ready_count += created
        return created

    def _schedule_replenish(self) -> None:
        if self._shutting_down or not self.manage_warm_pods or self.warm_pool_size <= 0:
            return
        task = asyncio.create_task(self._replenish_bg())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _replenish_bg(self) -> None:
        try:
            await asyncio.to_thread(self._ensure_warm_pods_sync)
        except Exception:  # noqa: BLE001
            pass

    def _claim_pod_sync(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        candidates = self._list_ready_pods_sync()
        audit_failures: list[str] = []

        for pod in candidates:
            meta = pod.get("metadata") or {}
            pod_name = str(meta.get("name", ""))
            rv = str(meta.get("resourceVersion", ""))
            if not pod_name or not rv:
                continue
            errs = audit_warm_pod_security(pod, self.label_prefix)
            if errs:
                audit_failures.append(f"{pod_name}: {', '.join(errs)}")
                continue

            patch_body: dict[str, Any] = {
                "metadata": {
                    "resourceVersion": rv,
                    "ownerReferences": None,
                    "labels": {
                        f"{self.label_prefix}/warm-pool": "claimed",
                        f"{self.label_prefix}/owner-sub-hash": owner_sub_hash,
                        f"{self.label_prefix}/session-id": session_id,
                    },
                }
            }
            path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
            status, resp = self._transport.request(
                "PATCH",
                path,
                body=patch_body,
                content_type="application/merge-patch+json",
            )
            if status == 409:
                continue
            if status != 200:
                raise K8sApiError(status, str(resp.get("message", f"failed to claim pod {pod_name}")))

            claimed_pod = resp if isinstance(resp, dict) and resp.get("spec") else pod
            pod_ip, port = self._extract_pod_endpoint(claimed_pod, pod_name)
            pod_secret = self._extract_pod_secret(claimed_pod, pod_name)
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
                "no compliant warm-pool pod available (failed security audit: "
                + "; ".join(audit_failures)
                + ")"
            )
        raise RuntimeError(f"no warm-pool pods ready in namespace {self.namespace!r}")

    def _delete_owned_pod_sync(self, pod_name: str, expected_owner_sub_hash: str) -> None:
        path = f"/api/v1/namespaces/{quote(self.namespace)}/pods/{quote(pod_name)}"
        status, pod = self._transport.request("GET", path)
        if status == 404:
            self._pod_endpoints.pop(pod_name, None)
            self._pod_secrets.pop(pod_name, None)
            return
        if status != 200:
            raise K8sApiError(status, str(pod.get("message", "failed to inspect pod before delete")))
        labels = (pod.get("metadata") or {}).get("labels") or {}
        actual_owner = labels.get(f"{self.label_prefix}/owner-sub-hash")
        if actual_owner != expected_owner_sub_hash:
            raise PermissionError(f"refusing to delete pod {pod_name}: owner-sub-hash mismatch")
        del_status, del_resp = self._transport.request("DELETE", f"{path}?gracePeriodSeconds=0")
        if del_status not in (200, 202, 404):
            raise K8sApiError(del_status, str(del_resp.get("message", f"failed to delete pod {pod_name}")))
        self._pod_endpoints.pop(pod_name, None)
        self._pod_secrets.pop(pod_name, None)

    async def start(self) -> None:
        try:
            if self.manage_warm_pods:
                await asyncio.to_thread(self._ensure_warm_pods_sync)
            else:
                await asyncio.to_thread(self._list_ready_pods_sync)
        except Exception:  # noqa: BLE001
            pass

    async def shutdown(self) -> None:
        self._shutting_down = True
        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)

    async def claim_slot(self, owner_sub_hash: str, session_id: str) -> tuple[SlotHandle, bool, float]:
        slot, warm_hit, latency_ms = await asyncio.to_thread(self._claim_pod_sync, owner_sub_hash, session_id)
        self._schedule_replenish()
        return slot, warm_hit, latency_ms

    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
    ) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        new_slot, warm_hit, _claim_ms = await asyncio.to_thread(
            self._claim_pod_sync, owner_sub_hash, session_id
        )
        if old_slot.pod_name:
            await asyncio.to_thread(self._delete_owned_pod_sync, old_slot.pod_name, owner_sub_hash)
        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._schedule_replenish()
        return new_slot, warm_hit, total_ms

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
