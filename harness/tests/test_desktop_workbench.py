#!/usr/bin/env python3
# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184)
"""Comprehensive offline E2E verification suite for the Non-Root Hybrid Desktop Runtime:
  - Same-origin static serving, COOP/COEP/CORP, strict Desktop CSP, and JSPI/COI fallback UI
  - Broker-locked Wisp v1 multiplexer (strict pod:7682 & pod:5640 allowlist; fail-closed refusal
    of raw IPs, loopback, RFC1918, IMDS, external hosts, cluster DNS, UDP, and foreign pods)
  - Non-root `nexus-exec` remote execution (zero sshd/sudo/SSH keys, stdio EOF, exit codes,
    sanitized env propagation, jailed cwd traversal refusal)
  - Pure-Python non-root `9p2000.L` `/work` server (read/write/mkdir/readdir/unlink roundtrip,
    UID 65532 metadata, `..` traversal refusal, symlink escape refusal, `Tmknod` & `chown` refusal)
  - Live dual-socket `13m` pre-expiry `HANDOVER` migrating BOTH an active `exec` process AND
    an open `9p2000.L` file descriptor across a forced old-WS close past the old deadline with
    zero dropped bytes, plus strict revocation termination at `max_ws_lifetime_seconds`
  - Full `KubernetesWarmPoolBackend` -> per-pod HMAC `SessionAgentServer` (`/exec` + `/9p`)
    end-to-end integration including cross-channel replay refusal and live HANDOVER
  - Air-gapped `table-only` `routing-zshrc` (table lookup, `/work/.tabsplit/verdicts` cache,
    `> 2 s` CPU auto-demotion via `ts_precmd`, fail-safe to `pod` for all unknown commands)
  - Offline SHA-256 desktop asset bundle verification in `build-image.sh`
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
DESKTOP_DIR = WORKBENCH_DIR / "desktop"
sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator, compute_owner_sub_hash  # noqa: E402
from broker import DESKTOP_CSP, DESKTOP_STATIC_CSP, MAX_CLIENTS_PER_SESSION, TerminalBroker  # noqa: E402
from desktop.exec_9p import (  # noqa: E402
    EXEC_EXIT,
    EXEC_START,
    EXEC_STDERR,
    EXEC_STDIN,
    EXEC_STDIN_EOF,
    EXEC_STDOUT,
    ExecFrameDecoder,
    LINUX_EINVAL,
    LINUX_EPERM,
    NineP2000LClient,
    NineP2000LServer,
    NinePError,
    NinePFrameDecoder,
    P9_DOTL_RDONLY,
    P9_DOTL_RDWR,
    P9_DOTL_TRUNC,
    P9_MAX_MSIZE,
    P9_NOFID,
    P9_RATTACH,
    P9_RGETATTR,
    P9_RWALK,
    P9_TATTACH,
    P9_TGETATTR,
    P9_TWALK,
    P9_VERSION,
    _pack_p9_msg,
    _pack_p9_str,
    encode_exec_frame,
    run_exec_channel,
)
from desktop.wisp_mux import (  # noqa: E402
    WISP_CLOSE_BLOCKED,
    WISP_CLOSE_THROTTLED,
    WISP_INITIAL_BUFFER,
    WISP_PKT_CLOSE,
    WISP_PKT_CONTINUE,
    WISP_PKT_DATA,
    WISP_STREAM_TCP,
    WISP_STREAM_UDP,
    WS_CLOSE_AUTH_EXPIRED,
    WS_CLOSE_HANDOVER_COMPLETE,
    WispDestinationBlockedError,
    WispMuxManager,
    WispMuxSession,
    compute_handover_seconds,
    decode_wisp_packet,
    encode_wisp_close,
    encode_wisp_connect,
    encode_wisp_data,
    encode_wisp_handover,
    serve_wisp_connection,
    validate_wisp_destination,
)
from k8s_backend import KubernetesWarmPoolBackend, SessionPodConfig  # noqa: E402
from session_agent import SessionAgentServer, _install_sigchld_reaper, compute_agent_signature  # noqa: E402
from ws_protocol import (  # noqa: E402
    AsyncWebSocketServerConn,
    MAX_FRAME_BYTES,
    OP_BINARY,
    OP_TEXT,
    SyncWebSocketClient,
    WebSocketClosed,
    WebSocketError,
)

BUILT_DESKTOP_IMAGE = (
    "registry.example.invalid/spiegel/nexus-workspaces/desktop-workbench:"
    "3.15.2-alpine3.24@sha256:3333333333333333333333333333333333333333333333333333333333333333"
)
XHR_HDR = {"X-Requested-With": "nexus-terminal-workbench"}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if isinstance(body, dict):
        raw_body = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        raw_body = body
    req = Request(url, data=raw_body, headers=hdrs, method=method)
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=10.0) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as err:
        try:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


def _origin_for(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def _alice_headers(port: int) -> dict[str, str]:
    return {
        "Origin": _origin_for(port),
        "X-Forwarded-User": "alice-sub-001",
        "X-Forwarded-Preferred-Username": "alice",
        "X-Forwarded-Groups": "developer,admin",
        **XHR_HDR,
    }


def _bob_headers(port: int) -> dict[str, str]:
    return {
        "Origin": _origin_for(port),
        "X-Forwarded-User": "bob-sub-002",
        "X-Forwarded-Preferred-Username": "bob",
        "X-Forwarded-Groups": "developer",
        **XHR_HDR,
    }


def _spawn_broker_subprocess(extra_args: list[str]) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    env = dict(os.environ)
    env["NEXUS_LEAKED_TEST_SECRET"] = "must-never-enter-desktop-exec"
    cmd = [
        sys.executable,
        str(WORKBENCH_DIR / "broker.py"),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        *extra_args,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    assert proc.stdout is not None
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line:
            return proc, json.loads(line.strip())
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"broker exited early ({proc.returncode}): {err}")
        time.sleep(0.05)
    proc.kill()
    raise RuntimeError("broker did not emit ready JSON line")


def _stop_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except Exception:  # noqa: BLE001
                pass


class _SyncWispClientHelper:
    """Minimal synchronous Wisp v1 multiplexer test client supporting dual-socket HANDOVER."""

    def __init__(self, ws: SyncWebSocketClient) -> None:
        self.ws = ws
        self.conn_id: str = ""
        self.epoch: int = 0
        self.stream_data: dict[int, bytearray] = {}
        self.stream_closed: dict[int, int] = {}
        self.stream_continued: set[int] = set()
        self.continue_counts: dict[int, int] = {}
        self.last_continue_window: dict[int, int] = {}
        self.controls: list[dict[str, Any]] = []
        self._wait_initial_ready()

    def _pump_once(self, timeout: float = 3.0) -> None:
        msg = self.ws.recv(timeout=timeout)
        if msg.opcode == OP_TEXT:
            ctrl = json.loads(msg.text)
            self.controls.append(ctrl)
            if ctrl.get("type") == "wisp_ready" and ctrl.get("conn_id"):
                self.conn_id = str(ctrl["conn_id"])
                self.epoch = int(ctrl.get("epoch", 1))
        elif msg.opcode == OP_BINARY:
            ptype, sid, payload = decode_wisp_packet(msg.payload)
            if ptype == WISP_PKT_DATA:
                self.stream_data.setdefault(sid, bytearray()).extend(payload)
            elif ptype == WISP_PKT_CONTINUE:
                self.stream_continued.add(sid)
                self.continue_counts[sid] = self.continue_counts.get(sid, 0) + 1
                if len(payload) >= 4:
                    self.last_continue_window[sid] = int(struct.unpack_from("<I", payload, 0)[0])
            elif ptype == WISP_PKT_CLOSE:
                self.stream_closed[sid] = payload[0] if payload else 0

    def _wait_initial_ready(self) -> None:
        deadline = time.monotonic() + 5.0
        while (not self.conn_id or 0 not in self.stream_continued) and time.monotonic() < deadline:
            self._pump_once(timeout=max(0.1, deadline - time.monotonic()))
        if not self.conn_id:
            raise AssertionError("did not receive wisp_ready with conn_id")

    def connect_stream(self, stream_id: int, host: str, port: int, *, stream_type: int = WISP_STREAM_TCP) -> str:
        self.ws.send_binary(encode_wisp_connect(stream_id, host, port, stream_type=stream_type))
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if stream_id in self.stream_continued:
                return "open"
            if stream_id in self.stream_closed:
                return f"closed:{self.stream_closed[stream_id]}"
            self._pump_once(timeout=max(0.1, deadline - time.monotonic()))
        raise AssertionError(f"timed out waiting for CONNECT response for stream {stream_id}")

    def send_stream_data(self, stream_id: int, data: bytes) -> None:
        self.ws.send_binary(encode_wisp_data(stream_id, data))

    def recv_9p_packet(self, stream_id: int, timeout: float = 5.0) -> bytes:
        decoder = NinePFrameDecoder()
        buf = self.stream_data.setdefault(stream_id, bytearray())
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if buf:
                pkts = decoder.feed(bytes(buf))
                buf.clear()
                if pkts:
                    if len(pkts) > 1:
                        buf.extend(b"".join(pkts[1:]))
                    return pkts[0]
            self._pump_once(timeout=max(0.1, deadline - time.monotonic()))
        raise AssertionError(f"timed out waiting for 9p response on stream {stream_id}")

    def make_9p_client(self, stream_id: int) -> NineP2000LClient:
        def _exchange(req_pkt: bytes) -> bytes:
            self.send_stream_data(stream_id, req_pkt)
            return self.recv_9p_packet(stream_id)

        return NineP2000LClient(_exchange)

    def recv_exec_frames(self, stream_id: int, decoder: ExecFrameDecoder, timeout: float = 5.0) -> list[tuple[int, bytes]]:
        buf = self.stream_data.setdefault(stream_id, bytearray())
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if buf:
                frames = decoder.feed(bytes(buf))
                buf.clear()
                if frames:
                    return frames
            self._pump_once(timeout=max(0.1, deadline - time.monotonic()))
        raise AssertionError(f"timed out waiting for exec frames on stream {stream_id}")

    def handover_to(
        self,
        new_ws: SyncWebSocketClient,
        *,
        new_epoch: int,
        use_binary: bool = False,
        bidirectional_fence: bool = True,
    ) -> dict[str, Any]:
        old_ws = self.ws
        prev_conn = self.conn_id
        # Consume awaiting_handover wisp_ready + CONTINUE(0) on new_ws.
        got_ready = False
        got_cont = False
        deadline = time.monotonic() + 5.0
        while not (got_ready and got_cont) and time.monotonic() < deadline:
            msg = new_ws.recv(timeout=max(0.1, deadline - time.monotonic()))
            if msg.opcode == OP_TEXT:
                ctrl = json.loads(msg.text)
                if ctrl.get("type") == "wisp_ready" and ctrl.get("awaiting_handover") is True:
                    got_ready = True
            elif msg.opcode == OP_BINARY:
                ptype, sid, _ = decode_wisp_packet(msg.payload)
                if ptype == WISP_PKT_CONTINUE and sid == 0:
                    got_cont = True
        if not got_ready:
            raise AssertionError("new_ws did not advertise awaiting_handover=True")

        if bidirectional_fence:
            # R1-H1: Freeze client sends on old_ws and emit ordered client fence before HANDOVER.
            old_ws.send_text(json.dumps({"type": "handover_client_fence", "epoch": new_epoch}))

        if use_binary:
            new_ws.send_binary(encode_wisp_handover(prev_conn, new_epoch, seq=1, client_fence=bidirectional_fence))
        else:
            new_ws.send_text(
                json.dumps(
                    {
                        "type": "HANDOVER",
                        "prev_conn_id": prev_conn,
                        "epoch": new_epoch,
                        "client_fence": bidirectional_fence,
                    }
                )
            )

        # Drain EVERY server->client tail frame on old_ws until handover_server_fence arrives!
        if bidirectional_fence:
            got_server_fence = False
            deadline = time.monotonic() + 5.0
            while not got_server_fence and time.monotonic() < deadline:
                try:
                    msg = old_ws.recv(timeout=max(0.1, deadline - time.monotonic()))
                except WebSocketClosed:
                    break
                if msg.opcode == OP_TEXT:
                    ctrl = json.loads(msg.text)
                    self.controls.append(ctrl)
                    if ctrl.get("type") == "handover_server_fence":
                        got_server_fence = True
                elif msg.opcode == OP_BINARY:
                    ptype, sid, payload = decode_wisp_packet(msg.payload)
                    if ptype == WISP_PKT_DATA:
                        self.stream_data.setdefault(sid, bytearray()).extend(payload)
                    elif ptype == WISP_PKT_CONTINUE:
                        self.stream_continued.add(sid)
                        self.continue_counts[sid] = self.continue_counts.get(sid, 0) + 1
                    elif ptype == WISP_PKT_CLOSE:
                        self.stream_closed[sid] = payload[0] if payload else 0
            if not got_server_fence:
                raise AssertionError("old_ws did not emit handover_server_fence")

        # Now collect handover_ack (and any buffered post-handover frames) on new_ws in strict order.
        ack: dict[str, Any] | None = None
        deadline = time.monotonic() + 5.0
        while ack is None and time.monotonic() < deadline:
            msg = new_ws.recv(timeout=max(0.1, deadline - time.monotonic()))
            if msg.opcode == OP_TEXT:
                ctrl = json.loads(msg.text)
                if ctrl.get("type") == "handover_ack":
                    ack = ctrl
            elif msg.opcode == OP_BINARY:
                ptype, sid, payload = decode_wisp_packet(msg.payload)
                if ptype == WISP_PKT_DATA:
                    self.stream_data.setdefault(sid, bytearray()).extend(payload)
                elif ptype == WISP_PKT_CONTINUE:
                    self.stream_continued.add(sid)
                    self.continue_counts[sid] = self.continue_counts.get(sid, 0) + 1
        if ack is None:
            raise AssertionError("did not receive handover_ack on new_ws")
        self.ws = new_ws
        self.conn_id = str(ack["conn_id"])
        self.epoch = int(ack["epoch"])
        return ack


class _MockK8sDesktopTransport:
    """In-memory Kubernetes API mock backing real local SessionAgentServer pods."""

    def __init__(self, work_root_base: Path) -> None:
        self._lock = threading.Lock()
        self.pods: dict[str, dict[str, Any]] = {}
        self.secrets: dict[str, dict[str, Any]] = {}
        self.agents: dict[str, SessionAgentServer] = {}
        self._work_root_base = work_root_base
        self._loop: asyncio.AbstractEventLoop | None = None
        self._rv = 1

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def _start_agent_for_pod(self, pod_name: str, secret_val: str) -> int:
        assert self._loop is not None
        work_dir = self._work_root_base / f"work-{pod_name}"
        work_dir.mkdir(parents=True, exist_ok=True)

        async def _make_and_start() -> int:
            agent = SessionAgentServer(
                host="127.0.0.1",
                port=0,
                secret=secret_val,
                work_dir=work_dir,
                backend_mode="local-pty",
            )
            await agent.start()
            self.agents[pod_name] = agent
            return agent.bound_port

        fut = asyncio.run_coroutine_threadsafe(_make_and_start(), self._loop)
        return fut.result(timeout=10.0)

    async def shutdown_agents(self) -> None:
        for agent in list(self.agents.values()):
            await agent.shutdown()
        self.agents.clear()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]:
        del content_type
        parsed = urlparse(path)
        parts = [p for p in parsed.path.split("/") if p]
        qs = parse_qs(parsed.query)
        with self._lock:
            if len(parts) == 5 and parts[4] == "pods" and method == "GET":
                sel = (qs.get("labelSelector") or [""])[0]
                req_labels: dict[str, str] = {}
                for item in sel.split(","):
                    if "=" in item:
                        k, v = item.split("=", 1)
                        req_labels[k] = v
                matched = []
                for pod in self.pods.values():
                    labels = (pod.get("metadata") or {}).get("labels") or {}
                    if all(labels.get(k) == v for k, v in req_labels.items()):
                        matched.append(json.loads(json.dumps(pod)))
                return 200, {"items": matched}

            if len(parts) == 5 and parts[4] == "pods" and method == "POST":
                assert body is not None
                pod = json.loads(json.dumps(body))
                pname = str(pod["metadata"]["name"])
                self._rv += 1
                pod["metadata"]["uid"] = f"uid-{secrets.token_hex(6)}"
                pod["metadata"]["resourceVersion"] = str(self._rv)
                pod["status"] = {
                    "phase": "Running",
                    "podIP": "127.0.0.1",
                    "conditions": [{"type": "Ready", "status": "True"}],
                }
                self.pods[pname] = pod
                return 201, json.loads(json.dumps(pod))

            if len(parts) == 5 and parts[4] == "secrets" and method == "POST":
                assert body is not None
                sec = json.loads(json.dumps(body))
                sname = str(sec["metadata"]["name"])
                self.secrets[sname] = sec
                # Launch real SessionAgentServer for the owning pod using its exact 0440 secret.
                import base64

                owners = sec["metadata"].get("ownerReferences") or []
                if owners:
                    pname = str(owners[0]["name"])
                    secret_val = base64.b64decode(sec["data"]["secret"]).decode("utf-8")
                    bound_port = self._start_agent_for_pod(pname, secret_val)
                    pod = self.pods[pname]
                    anns = pod["metadata"].setdefault("annotations", {})
                    anns["nexus.workspace/agent-port"] = str(bound_port)
                return 201, sec

            if len(parts) == 6 and parts[4] == "pods":
                pname = parts[5]
                pod = self.pods.get(pname)
                if method == "GET":
                    if pod is None:
                        return 404, {"message": "not found"}
                    return 200, json.loads(json.dumps(pod))
                if method == "PATCH":
                    if pod is None:
                        return 404, {"message": "not found"}
                    assert body is not None
                    req_rv = str((body.get("metadata") or {}).get("resourceVersion") or "")
                    if req_rv and req_rv != pod["metadata"]["resourceVersion"]:
                        return 409, {"message": "resourceVersion conflict"}
                    self._rv += 1
                    pod["metadata"]["resourceVersion"] = str(self._rv)
                    pod["metadata"]["labels"].update((body.get("metadata") or {}).get("labels") or {})
                    return 200, json.loads(json.dumps(pod))
                if method == "DELETE":
                    self.pods.pop(pname, None)
                    return 200, {}

            if len(parts) == 6 and parts[4] == "secrets" and method == "DELETE":
                self.secrets.pop(parts[5], None)
                return 200, {}

            return 404, {"message": f"unhandled mock path {method} {path}"}


class TestDesktopWorkbenchRuntime(unittest.TestCase):
    """Offline E2E tests for WS-UX-4c (#184) Hybrid Desktop Runtime."""

    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test-desktop-wb-"))
        self.procs: list[subprocess.Popen[Any]] = []

    def tearDown(self) -> None:
        for proc in reversed(self.procs):
            _stop_proc(proc)
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _start_desktop_broker(
        self,
        *,
        extra_args: list[str] | None = None,
        desktop_enabled: bool = True,
    ) -> tuple[str, int, dict[str, Any]]:
        args = [
            "--backend",
            "local-pty",
            "--allow-unverified-local-headers",
            "--warm-pool-size",
            "2",
            "--max-sessions-per-user",
            "3",
            "--max-total-sessions",
            "8",
            "--allowed-roles",
            "admin,developer",
            "--base-path",
            "/terminal",
        ]
        if desktop_enabled:
            args.extend(["--desktop-enabled", "--desktop-path", "/desktop/"])
        if extra_args:
            args.extend(extra_args)
        proc, info = _spawn_broker_subprocess(args)
        self.procs.append(proc)
        port = int(info["port"])
        return f"http://127.0.0.1:{port}", port, info

    def _create_session(self, base: str, port: int, headers: dict[str, str], title: str = "Desktop") -> str:
        st, _hdrs, body = _http_req(
            f"{base}/desktop/api/sessions",
            method="POST",
            headers=headers,
            body={"title": title},
        )
        self.assertEqual(st, 201, f"create session failed ({st}): {body!r}")
        return str(json.loads(body.decode("utf-8"))["session_id"])

    def test_desktop_disabled_by_default_preserves_existing_terminal_behavior(self) -> None:
        base, port, info = self._start_desktop_broker(desktop_enabled=False)
        self.assertNotIn("desktop_enabled", info)
        hdrs = _alice_headers(port)
        st_d, _h_d, _b_d = _http_req(f"{base}/desktop/", headers=hdrs)
        self.assertEqual(st_d, 404)
        st_p, _h_p, _b_p = _http_req(f"{base}/desktop/api/auth/ping", headers=hdrs)
        self.assertEqual(st_p, 404)
        # Terminal UI remains 100% functional without COOP/COEP headers.
        st_t, h_t, _b_t = _http_req(f"{base}/terminal/", headers=hdrs)
        self.assertEqual(st_t, 200)
        self.assertNotIn("cross-origin-opener-policy", h_t)
        self.assertNotIn("cross-origin-embedder-policy", h_t)

    def test_coop_coep_strict_csp_same_origin_static_and_browser_fallback(self) -> None:
        # Prepare a custom static dir with an outside secret + escaping symlink to verify confinement.
        outside_secret = self.tmp_dir / "outside-secret.txt"
        outside_secret.write_text("TOP_SECRET_OUTSIDE_STATIC\n", encoding="utf-8")
        static_dir = self.tmp_dir / "static"
        shutil.copytree(DESKTOP_DIR / "static", static_dir)
        os.symlink(outside_secret, static_dir / "escape-link.txt")

        base, port, info = self._start_desktop_broker(
            extra_args=["--desktop-static-dir", str(static_dir)]
        )
        self.assertIs(info.get("desktop_enabled"), True)
        hdrs = _alice_headers(port)

        # 1. `/desktop` redirects cleanly to `/desktop/` with COOP/COEP/CORP + Desktop CSP.
        st_redir, h_redir, _ = _http_req(f"{base}/desktop", headers=hdrs)
        self.assertEqual(st_redir, 302)
        self.assertEqual(h_redir.get("location"), "/desktop/")
        self.assertEqual(h_redir.get("cross-origin-opener-policy"), "same-origin")
        self.assertEqual(h_redir.get("cross-origin-embedder-policy"), "require-corp")
        self.assertEqual(h_redir.get("cross-origin-resource-policy"), "same-origin")
        self.assertEqual(h_redir.get("content-security-policy"), DESKTOP_CSP)

        # 2. `GET /desktop/` returns dark-v3 shell with JSPI/COI fallback link to `/terminal/`.
        st_root, h_root, b_root = _http_req(f"{base}/desktop/", headers=hdrs)
        self.assertEqual(st_root, 200)
        self.assertEqual(h_root.get("cross-origin-opener-policy"), "same-origin")
        self.assertEqual(h_root.get("cross-origin-embedder-policy"), "require-corp")
        self.assertEqual(h_root.get("cross-origin-resource-policy"), "same-origin")
        self.assertEqual(h_root.get("content-security-policy"), DESKTOP_CSP)
        self.assertNotIn("unsafe-inline", DESKTOP_CSP)
        html_text = b_root.decode("utf-8")
        self.assertIn('href="/terminal/"', html_text)
        self.assertIn("Open Terminal (/terminal/)", html_text)
        self.assertIn("WebAssembly.Suspending", html_text)
        self.assertNotIn("https://unkernel.dev", html_text)

        # 3. `desktop.js` checks `WebAssembly.Suspending` + `crossOriginIsolated` and drives HANDOVER.
        st_js, h_js, b_js = _http_req(f"{base}/desktop/assets/desktop.js", headers=hdrs)
        self.assertEqual(st_js, 200)
        self.assertEqual(h_js.get("cross-origin-embedder-policy"), "require-corp")
        js_text = b_js.decode("utf-8")
        self.assertIn("WebAssembly.Suspending", js_text)
        self.assertIn("crossOriginIsolated", js_text)
        self.assertIn("/api/auth/ping", js_text)
        self.assertIn("HANDOVER", js_text)

        # 4. Same-origin static assets serve cleanly; traversal & symlink escape fail closed (404).
        st_man, h_man, b_man = _http_req(f"{base}/desktop/static/manifest.json", headers=hdrs)
        self.assertEqual(st_man, 200)
        self.assertEqual(h_man.get("cross-origin-resource-policy"), "same-origin")
        self.assertEqual(json.loads(b_man.decode("utf-8"))["origin_policy"], "same-origin-only")

        for bad_rel in ("../broker.py", "..%2Fbroker.py", "escape-link.txt", "nonexistent.wasm"):
            st_bad, _h_bad, _b_bad = _http_req(f"{base}/desktop/static/{bad_rel}", headers=hdrs)
            self.assertEqual(st_bad, 404, f"static path {bad_rel!r} must fail closed with 404")

        # 5. `/desktop/api/auth/ping` enforces auth, roles, and same-origin.
        st_unauth, _, _ = _http_req(f"{base}/desktop/api/auth/ping")
        self.assertEqual(st_unauth, 401)
        st_bad_role, _, _ = _http_req(
            f"{base}/desktop/api/auth/ping",
            headers={"X-Forwarded-User": "viewer-01", "X-Forwarded-Groups": "viewer"},
        )
        self.assertEqual(st_bad_role, 403)
        st_xorigin, _, _ = _http_req(
            f"{base}/desktop/api/auth/ping",
            headers={**hdrs, "Origin": "https://other-stream.apps.example"},
        )
        self.assertEqual(st_xorigin, 403)
        st_ok, h_ok, b_ok = _http_req(f"{base}/desktop/api/auth/ping", headers=hdrs)
        self.assertEqual(st_ok, 200)
        self.assertEqual(h_ok.get("cross-origin-opener-policy"), "same-origin")
        ping_data = json.loads(b_ok.decode("utf-8"))
        self.assertIs(ping_data["ok"], True)
        self.assertEqual(ping_data["sub_hash"], compute_owner_sub_hash("alice-sub-001"))
        self.assertEqual(ping_data["expires_in_s"], 900)
        self.assertEqual(ping_data["handover_at_s"], 780)
        self.assertEqual(compute_handover_seconds(900), 780)

    def test_wisp_allowlist_refuses_raw_ips_external_hosts_and_other_users_pods(self) -> None:
        # Pure allowlist unit proof
        self.assertEqual(validate_wisp_destination(WISP_STREAM_TCP, "pod", 7682), "exec")
        self.assertEqual(validate_wisp_destination(WISP_STREAM_TCP, "pod", 5640), "9p")
        forbidden_targets = [
            (WISP_STREAM_TCP, "127.0.0.1", 7682),
            (WISP_STREAM_TCP, "10.0.0.42", 7682),
            (WISP_STREAM_TCP, "169.254.169.254", 80),
            (WISP_STREAM_TCP, "::1", 7682),
            (WISP_STREAM_TCP, "[::1]", 7682),
            (WISP_STREAM_TCP, "localhost", 7682),
            (WISP_STREAM_TCP, "unkernel.dev", 443),
            (WISP_STREAM_TCP, "example.com", 80),
            (WISP_STREAM_TCP, "kubernetes.default.svc", 443),
            (WISP_STREAM_TCP, "terminal-broker.workbench.svc.cluster.local", 7681),
            (WISP_STREAM_TCP, "pod", 22),
            (WISP_STREAM_TCP, "pod", 80),
            (WISP_STREAM_TCP, "pod", 7681),
            (WISP_STREAM_TCP, "pod", 8443),
            (WISP_STREAM_TCP, "pod.", 7682),
            (WISP_STREAM_UDP, "pod", 7682),
        ]
        for stype, host, dport in forbidden_targets:
            with self.assertRaises(WispDestinationBlockedError, msg=f"must block {stype}/{host}:{dport}"):
                validate_wisp_destination(stype, host, dport)

        # Live broker Wisp WebSocket proof
        base, port, _ = self._start_desktop_broker()
        alice_hdrs = _alice_headers(port)
        bob_hdrs = _bob_headers(port)
        alice_sid = self._create_session(base, port, alice_hdrs, "Alice Desktop")

        # CSWSH: missing Origin and cross-origin MUST fail 403.
        with self.assertRaises(WebSocketError) as ctx_no_orig:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{alice_sid}",
                headers={"X-Forwarded-User": "alice-sub-001", "X-Forwarded-Groups": "developer"},
            )
        self.assertIn("403", str(ctx_no_orig.exception))

        with self.assertRaises(WebSocketError) as ctx_xorig:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{alice_sid}",
                headers={**alice_hdrs, "Origin": "https://evil-stream.apps.example"},
            )
        self.assertIn("403", str(ctx_xorig.exception))

        # Cross-user isolation: Bob MUST get uniform 404 on Alice's Wisp session.
        with self.assertRaises(WebSocketError) as ctx_bob:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{alice_sid}",
                headers=bob_hdrs,
            )
        self.assertIn("404", str(ctx_bob.exception))

        # Alice connects legitimately: pod:7682 & pod:5640 admitted, every forbidden destination gets Wisp CLOSE 0x47.
        ws = SyncWebSocketClient.connect(
            "127.0.0.1",
            port,
            f"/desktop/ws/wisp/{alice_sid}?epoch=1",
            headers=alice_hdrs,
        )
        try:
            mux = _SyncWispClientHelper(ws)
            self.assertEqual(mux.connect_stream(1, "pod", 7682), "open")
            self.assertEqual(mux.connect_stream(2, "pod", 5640), "open")
            for idx, (stype, host, dport) in enumerate(forbidden_targets, start=10):
                res = mux.connect_stream(idx, host, dport, stream_type=stype)
                self.assertEqual(
                    res,
                    f"closed:{WISP_CLOSE_BLOCKED}",
                    f"Wisp broker must immediately reject {host}:{dport} with CLOSE 0x47, got {res}",
                )
        finally:
            ws.close()

    def test_nexus_exec_cli_stdio_exit_codes_env_and_cwd_jail(self) -> None:
        base, port, _ = self._start_desktop_broker()
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "Exec Test")
        wisp_url = f"ws://127.0.0.1:{port}/desktop/ws/wisp/{sid}?epoch=1"

        def _run_cli(extra_args: list[str], stdin_data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                [
                    sys.executable,
                    str(DESKTOP_DIR / "nexus-exec"),
                    "--wisp-ws",
                    wisp_url,
                    "--origin",
                    _origin_for(port),
                    "--header",
                    "X-Forwarded-User:alice-sub-001",
                    "--header",
                    "X-Forwarded-Groups:developer",
                    *extra_args,
                ],
                input=stdin_data,
                capture_output=True,
                timeout=15.0,
            )

        # 1. Stdio pipe mode + EOF half-close + stdout/stderr separation + env propagation + secret stripping.
        py_script = (
            "import os, sys; "
            "data = sys.stdin.read(); "
            "sys.stdout.write(f'OUT:{data.strip()}|ENV:{os.environ.get(\"MY_SAFE_VAR\")}|"
            "LD:{os.environ.get(\"LD_PRELOAD\")}|LEAK:{os.environ.get(\"NEXUS_LEAKED_TEST_SECRET\")}\\n'); "
            "sys.stderr.write('ERR_CHANNEL_OK\\n'); "
            "sys.exit(42)"
        )
        res = _run_cli(
            [
                "--stdio",
                "--env",
                "MY_SAFE_VAR=hello-4c",
                "--env",
                "LD_PRELOAD=/tmp/evil.so",
                "--",
                sys.executable,
                "-c",
                py_script,
            ],
            stdin_data=b"ping-from-tab\n",
        )
        self.assertEqual(res.returncode, 42, f"unexpected rc={res.returncode}, stderr={res.stderr!r}")
        self.assertEqual(
            res.stdout.decode("utf-8").strip(),
            "OUT:ping-from-tab|ENV:hello-4c|LD:None|LEAK:None",
        )
        self.assertIn("ERR_CHANNEL_OK", res.stderr.decode("utf-8"))

        # 2. CWD jail escape refusal (`/work/..` and `/etc` must fail closed).
        for bad_cwd in ("/work/../..", "/etc"):
            res_esc = _run_cli(["--stdio", "--cwd", bad_cwd, "--", sys.executable, "-c", "print('ESCAPED')"])
            self.assertNotIn(b"ESCAPED", res_esc.stdout)
            self.assertTrue(
                b"escapes" in res_esc.stderr or b"traversal" in res_esc.stderr,
                f"expected jail refusal for cwd={bad_cwd}, got stderr={res_esc.stderr!r}",
            )

    def test_non_root_9p2000l_roundtrip_and_jail_escapes(self) -> None:
        base, port, _ = self._start_desktop_broker()
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "9p Test")
        ws = SyncWebSocketClient.connect(
            "127.0.0.1",
            port,
            f"/desktop/ws/wisp/{sid}?epoch=1",
            headers=alice_hdrs,
        )
        try:
            mux = _SyncWispClientHelper(ws)
            self.assertEqual(mux.connect_stream(1, "pod", 5640), "open")
            p9 = mux.make_9p_client(1)
            msize, ver = p9.version(65536)
            self.assertEqual(ver, P9_VERSION)
            self.assertGreaterEqual(msize, 4096)
            root_fid = p9.attach()

            # Create subdirectory + file, write bytes, read back, and list directory.
            p9.mkdir(root_fid, "project")
            dir_fid, nwqid = p9.walk(root_fid, ["project"])
            self.assertEqual(nwqid, 1)
            file_fid, _ = p9.walk(dir_fid, [])
            p9.lcreate(file_fid, "notes.txt", P9_DOTL_RDWR | P9_DOTL_TRUNC, 0o644)
            payload = b"hello-from-9p2000L-nonroot\n"
            self.assertEqual(p9.write(file_fid, payload, 0), len(payload))
            self.assertEqual(p9.read(file_fid, 0, 1024), payload)
            p9.clunk(file_fid)

            # Readdir verifies notes.txt is present.
            p9.lopen(dir_fid, P9_DOTL_RDONLY)
            entries = p9.readdir(dir_fid)
            self.assertIn("notes.txt", entries)

            # Security 1: `..` escape above `/work` root MUST fail with EPERM.
            with self.assertRaises(NinePError) as ctx_dotdot:
                p9.walk(root_fid, [".."])
            self.assertEqual(ctx_dotdot.exception.linux_errno, LINUX_EPERM)

            with self.assertRaises(NinePError) as ctx_deep:
                p9.walk(root_fid, ["project", "..", ".."])
            self.assertEqual(ctx_deep.exception.linux_errno, LINUX_EPERM)

            # Security 2: Symlink targeting outside `/work` MUST be refused with EPERM.
            with self.assertRaises(NinePError) as ctx_sym_abs:
                p9.symlink(root_fid, "bad-abs", "/etc/passwd")
            self.assertEqual(ctx_sym_abs.exception.linux_errno, LINUX_EPERM)

            with self.assertRaises(NinePError) as ctx_sym_rel:
                p9.symlink(dir_fid, "bad-rel", "../../../etc/passwd")
            self.assertEqual(ctx_sym_rel.exception.linux_errno, LINUX_EPERM)

            # Security 3: Device node creation (`Tmknod`) MUST be refused with EPERM.
            with self.assertRaises(NinePError) as ctx_mknod:
                p9.mknod(root_fid, "null-dev")
            self.assertEqual(ctx_mknod.exception.linux_errno, LINUX_EPERM)

            # Security 4: Non-root `chown` (`Tsetattr` UID) MUST be refused with EPERM.
            with self.assertRaises(NinePError) as ctx_chown:
                p9.setattr_uid(root_fid, 0)
            self.assertEqual(ctx_chown.exception.linux_errno, LINUX_EPERM)

            # Verify cross-channel visibility: `nexus-exec` on `pod:7682` reads the exact file written via 9p!
            self.assertEqual(mux.connect_stream(2, "pod", 7682), "open")
            dec = ExecFrameDecoder()
            mux.send_stream_data(
                2,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps({"argv": ["cat", "project/notes.txt"], "tty": False}).encode("utf-8"),
                ),
            )
            out_buf = bytearray()
            got_exit: int | None = None
            while got_exit is None:
                for mtype, fpayload in mux.recv_exec_frames(2, dec):
                    if mtype == EXEC_STDOUT:
                        out_buf.extend(fpayload)
                    elif mtype == EXEC_EXIT:
                        (got_exit,) = struct.unpack("!i", fpayload)
            self.assertEqual(got_exit, 0)
            self.assertEqual(bytes(out_buf), payload)

            # Verify pre-planted escaping symlink inside `/work` cannot be walked or listed via 9p.
            outside = self.tmp_dir / "host-only-secret.txt"
            outside.write_text("SHOULD_NEVER_BE_READ\n", encoding="utf-8")
            self.assertEqual(mux.connect_stream(3, "pod", 7682), "open")
            dec3 = ExecFrameDecoder()
            mux.send_stream_data(
                3,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps(
                        {
                            "argv": [
                                sys.executable,
                                "-c",
                                f"import os; os.symlink({str(outside)!r}, 'planted_escape')",
                            ]
                        }
                    ).encode("utf-8"),
                ),
            )
            got_exit3: int | None = None
            while got_exit3 is None:
                for mtype, fpayload in mux.recv_exec_frames(3, dec3):
                    if mtype == EXEC_EXIT:
                        (got_exit3,) = struct.unpack("!i", fpayload)
            self.assertEqual(got_exit3, 0)

            with self.assertRaises(NinePError) as ctx_walk_esc:
                p9.walk(root_fid, ["planted_escape"])
            self.assertEqual(ctx_walk_esc.exception.linux_errno, LINUX_EPERM)

            root_list_fid, _ = p9.walk(root_fid, [])
            p9.lopen(root_list_fid, P9_DOTL_RDONLY)
            root_entries = p9.readdir(root_list_fid)
            self.assertNotIn("planted_escape", root_entries)

            # Cleanup file & directory via unlinkat.
            p9.unlinkat(dir_fid, "notes.txt", 0)
            p9.clunk(dir_fid)
            p9.clunk(root_list_fid)
            p9.clunk(root_fid)
        finally:
            ws.close()

    def test_live_dual_socket_handover_migrates_exec_and_9p_with_zero_dropped_bytes_and_enforces_revocation(
        self,
    ) -> None:
        # Short lifetime (3s) proves BOTH:
        #  (a) active exec + 9p streams survive past WS #1's 3s cap after authenticated HANDOVER;
        #  (b) an un-handed-over (revoked) socket still terminates strictly at 3s (zero bypass!).
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "3"])
        alice_hdrs = _alice_headers(port)
        bob_hdrs = _bob_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "Handover Test")

        ws1 = SyncWebSocketClient.connect(
            "127.0.0.1",
            port,
            f"/desktop/ws/wisp/{sid}?epoch=1",
            headers=alice_hdrs,
        )
        ws2: SyncWebSocketClient | None = None
        try:
            mux = _SyncWispClientHelper(ws1)
            conn1 = mux.conn_id

            # Open Stream 1 (live interactive echo process on pod:7682) + Stream 2 (open 9p file on pod:5640).
            self.assertEqual(mux.connect_stream(1, "pod", 7682), "open")
            self.assertEqual(mux.connect_stream(2, "pod", 5640), "open")

            # Start a stateful child process that echoes `PID:<pid>:SEQ:<line>` for each stdin line.
            echo_code = (
                "import os, sys\n"
                "pid = os.getpid()\n"
                "for line in sys.stdin:\n"
                "    sys.stdout.write(f'PID:{pid}:{line}')\n"
                "    sys.stdout.flush()\n"
            )
            exec_dec = ExecFrameDecoder()
            mux.send_stream_data(
                1,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps({"argv": [sys.executable, "-u", "-c", echo_code], "tty": False}).encode("utf-8"),
                ),
            )
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, b"before-handover-1\n"))
            before_out = bytearray()
            while b"before-handover-1\n" not in before_out:
                for mtype, fpayload in mux.recv_exec_frames(1, exec_dec):
                    if mtype == EXEC_STDOUT:
                        before_out.extend(fpayload)
            before_line = before_out.decode("utf-8").strip()
            self.assertTrue(before_line.startswith("PID:"))
            pid_before = before_line.split(":")[1]

            # Open 9p2000.L file handle and write chunk 1 BEFORE handover (keeping fid open!).
            p9 = mux.make_9p_client(2)
            p9.version(65536)
            root_fid = p9.attach()
            log_fid, _ = p9.walk(root_fid, [])
            p9.lcreate(log_fid, "handover.log", P9_DOTL_RDWR | P9_DOTL_TRUNC, 0o644)
            chunk1 = b"CHUNK1_BEFORE_HANDOVER\n"
            self.assertEqual(p9.write(log_fid, chunk1, 0), len(chunk1))

            # Negative handover checks before legitimate handover:
            # (1) Bob cannot steal Alice's conn_id (404).
            with self.assertRaises(WebSocketError) as ctx_steal:
                SyncWebSocketClient.connect(
                    "127.0.0.1",
                    port,
                    f"/desktop/ws/wisp/{sid}?epoch=2&handover={conn1}",
                    headers=bob_hdrs,
                )
            self.assertIn("404", str(ctx_steal.exception))

            # (2) Stale epoch (epoch=1 <= 1) refused (404).
            with self.assertRaises(WebSocketError) as ctx_stale:
                SyncWebSocketClient.connect(
                    "127.0.0.1",
                    port,
                    f"/desktop/ws/wisp/{sid}?epoch=1&handover={conn1}",
                    headers=alice_hdrs,
                )
            self.assertIn("404", str(ctx_stale.exception))

            # Legitimate pre-expiry OIDC ping + dual-socket HANDOVER onto WS #2 (epoch=2).
            st_ping, _, ping_body = _http_req(f"{base}/desktop/api/auth/ping", headers=alice_hdrs)
            self.assertEqual(st_ping, 200)
            self.assertIs(json.loads(ping_body.decode("utf-8"))["ok"], True)

            ws2 = SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{sid}?epoch=2&handover={conn1}",
                headers=alice_hdrs,
            )
            ack = mux.handover_to(ws2, new_epoch=2, use_binary=True)
            self.assertEqual(ack["prev_conn_id"], conn1)
            self.assertEqual(ack["epoch"], 2)
            self.assertEqual(ack["migrated_streams"], [1, 2])

            # Confirm WS #1 was retired with code 4000 ("handover complete") and force-close WS #1.
            try:
                ws1.recv(timeout=2.0)
                self.fail("expected WS #1 to close cleanly after handover")
            except WebSocketClosed as exc:
                self.assertEqual(exc.code, WS_CLOSE_HANDOVER_COMPLETE)
            ws1.close()

            # Send continuous sequence of numbered lines on Stream 1 across WS #2: zero dropped bytes, SAME PID!
            expected_lines = [f"after-handover-{i}\n" for i in range(10)]
            for line in expected_lines:
                mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, line.encode("utf-8")))
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN_EOF, b""))

            after_out = bytearray()
            got_exit: int | None = None
            while got_exit is None:
                for mtype, fpayload in mux.recv_exec_frames(1, exec_dec):
                    if mtype == EXEC_STDOUT:
                        after_out.extend(fpayload)
                    elif mtype == EXEC_EXIT:
                        (got_exit,) = struct.unpack("!i", fpayload)
            self.assertEqual(got_exit, 0)
            got_lines = after_out.decode("utf-8").splitlines()
            self.assertEqual(len(got_lines), len(expected_lines))
            for i, line in enumerate(got_lines):
                self.assertEqual(line, f"PID:{pid_before}:after-handover-{i}")

            # Continue writing & reading on the ALREADY-OPEN 9p `log_fid` over WS #2!
            chunk2 = b"CHUNK2_AFTER_HANDOVER\n"
            self.assertEqual(p9.write(log_fid, chunk2, len(chunk1)), len(chunk2))
            self.assertEqual(p9.read(log_fid, 0, 1024), chunk1 + chunk2)
            p9.clunk(log_fid)
            p9.clunk(root_fid)
        finally:
            ws1.close()
            if ws2 is not None:
                ws2.close()

        # Revocation proof: without authenticated handover, broker MUST enforce hard close 4401 at cap!
        ws_rev = SyncWebSocketClient.connect(
            "127.0.0.1",
            port,
            f"/desktop/ws/wisp/{sid}?epoch=1",
            headers=alice_hdrs,
        )
        try:
            _SyncWispClientHelper(ws_rev)
            # Revoked user cannot upgrade WS #2 (missing/revoked apps-login headers -> 401).
            with self.assertRaises(WebSocketError) as ctx_rev:
                SyncWebSocketClient.connect(
                    "127.0.0.1",
                    port,
                    f"/desktop/ws/wisp/{sid}?epoch=2&handover=wconn-0000000000000000",
                    headers={"Origin": _origin_for(port)},
                )
            self.assertIn("401", str(ctx_rev.exception))

            got_auth_expired = False
            closed_code: int | None = None
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                try:
                    msg = ws_rev.recv(timeout=1.0)
                    if msg.opcode == OP_TEXT:
                        ctrl = json.loads(msg.text)
                        if ctrl.get("type") == "auth_expired":
                            got_auth_expired = True
                except socket.timeout:
                    continue
                except WebSocketClosed as exc:
                    closed_code = exc.code
                    break
            self.assertTrue(got_auth_expired, "revoked Wisp socket must receive auth_expired control event")
            self.assertEqual(closed_code, WS_CLOSE_AUTH_EXPIRED)
        finally:
            ws_rev.close()

    def test_k8s_backend_to_real_session_agent_exec_9p_replay_refusal_and_handover(self) -> None:
        async def _scenario() -> None:
            loop = asyncio.get_running_loop()
            transport = _MockK8sDesktopTransport(self.tmp_dir)
            transport.bind_loop(loop)
            pod_cfg = SessionPodConfig(image=BUILT_DESKTOP_IMAGE, work_dir="/work")
            backend = KubernetesWarmPoolBackend(
                namespace="workbench",
                pod_config=pod_cfg,
                warm_pool_size=2,
                transport=transport,
            )
            auth = Authenticator(dev_login=False, allowed_roles=("developer",))
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                desktop_enabled=True,
                desktop_path="/desktop/",
                max_ws_lifetime_seconds=10,
            )
            await broker.start()
            try:
                port = broker.bound_port
                base = f"http://127.0.0.1:{port}"
                alice_hdrs = _alice_headers(port)
                bob_hdrs = _bob_headers(port)

                # Create two isolated per-person sessions backed by two separate real SessionAgentServer pods.
                st_a, _, body_a = await asyncio.to_thread(
                    _http_req, f"{base}/desktop/api/sessions", method="POST", headers=alice_hdrs, body={"title": "A"}
                )
                st_b, _, body_b = await asyncio.to_thread(
                    _http_req, f"{base}/desktop/api/sessions", method="POST", headers=bob_hdrs, body={"title": "B"}
                )
                self.assertEqual(st_a, 201)
                self.assertEqual(st_b, 201)
                sess_a = json.loads(body_a.decode("utf-8"))
                sess_b = json.loads(body_b.decode("utf-8"))
                self.assertNotEqual(sess_a["slot_id"], sess_b["slot_id"])

                # Verify cross-channel HMAC signature replay is refused by real SessionAgentServer!
                pod_a_name = sess_a["slot_id"]
                pod_a_ip, pod_a_port, pod_a_secret = backend._pod_endpoints[pod_a_name]
                ts_str = str(int(time.time()))
                nonce = secrets.token_hex(16)
                pty_sig = compute_agent_signature(
                    pod_a_secret, ts_str, nonce, sess_a["session_id"], sess_a["owner_sub_hash"], channel="pty"
                )
                bad_replay_hdrs = {
                    "X-Nexus-Agent-Timestamp": ts_str,
                    "X-Nexus-Agent-Nonce": nonce,
                    "X-Nexus-Agent-Signature": pty_sig,
                    "X-Nexus-Session-Id": sess_a["session_id"],
                    "X-Nexus-Owner-Hash": sess_a["owner_sub_hash"],
                }
                with self.assertRaises(WebSocketError) as ctx_replay:
                    await asyncio.to_thread(
                        SyncWebSocketClient.connect, pod_a_ip, pod_a_port, "/exec", headers=bad_replay_hdrs
                    )
                self.assertIn("401", str(ctx_replay.exception))

                # Drive real Wisp 9p + exec + dual-socket HANDOVER through KubernetesWarmPoolBackend -> SessionAgentServer!
                def _run_sync_k8s_handover() -> None:
                    ws1 = SyncWebSocketClient.connect(
                        "127.0.0.1",
                        port,
                        f"/desktop/ws/wisp/{sess_a['session_id']}?epoch=1",
                        headers=alice_hdrs,
                    )
                    ws2: SyncWebSocketClient | None = None
                    try:
                        mux = _SyncWispClientHelper(ws1)
                        self.assertEqual(mux.connect_stream(1, "pod", 5640), "open")
                        self.assertEqual(mux.connect_stream(2, "pod", 7682), "open")

                        p9 = mux.make_9p_client(1)
                        p9.version(65536)
                        rfid = p9.attach()
                        ffid, _ = p9.walk(rfid, [])
                        p9.lcreate(ffid, "k8s-pod-work.txt", P9_DOTL_RDWR | P9_DOTL_TRUNC, 0o644)
                        p9.write(ffid, b"K8S_AGENT_BEFORE\n", 0)

                        ws2 = SyncWebSocketClient.connect(
                            "127.0.0.1",
                            port,
                            f"/desktop/ws/wisp/{sess_a['session_id']}?epoch=2&handover={mux.conn_id}",
                            headers=alice_hdrs,
                        )
                        ack = mux.handover_to(ws2, new_epoch=2)
                        self.assertEqual(ack["migrated_streams"], [1, 2])
                        ws1.close()

                        # Write second chunk on migrated 9p stream via SessionAgentServer /9p!
                        p9.write(ffid, b"K8S_AGENT_AFTER\n", len(b"K8S_AGENT_BEFORE\n"))
                        self.assertEqual(p9.read(ffid, 0, 512), b"K8S_AGENT_BEFORE\nK8S_AGENT_AFTER\n")
                        p9.clunk(ffid)
                        p9.clunk(rfid)

                        # Run command on migrated exec stream via SessionAgentServer /exec confirming file in /work!
                        dec = ExecFrameDecoder()
                        mux.send_stream_data(
                            2,
                            encode_exec_frame(
                                EXEC_START,
                                json.dumps({"argv": ["cat", "k8s-pod-work.txt"], "tty": False}).encode("utf-8"),
                            ),
                        )
                        out = bytearray()
                        rc: int | None = None
                        while rc is None:
                            for mtype, fp in mux.recv_exec_frames(2, dec):
                                if mtype == EXEC_STDOUT:
                                    out.extend(fp)
                                elif mtype == EXEC_EXIT:
                                    (rc,) = struct.unpack("!i", fp)
                        self.assertEqual(rc, 0)
                        self.assertEqual(bytes(out), b"K8S_AGENT_BEFORE\nK8S_AGENT_AFTER\n")
                    finally:
                        ws1.close()
                        if ws2 is not None:
                            ws2.close()

                await asyncio.to_thread(_run_sync_k8s_handover)

                # Confirm Bob's isolated pod `/work` does NOT contain Alice's file!
                bob_work = self.tmp_dir / f"work-{sess_b['slot_id']}"
                self.assertFalse((bob_work / "k8s-pod-work.txt").exists())
            finally:
                await broker.shutdown()
                await transport.shutdown_agents()

        asyncio.run(_scenario())

    def test_routing_zshrc_table_cache_cpu_demotion_and_fail_safe_to_pod(self) -> None:
        zshrc = DESKTOP_DIR / "routing-zshrc"
        verdicts_file = self.tmp_dir / "work" / ".tabsplit" / "verdicts"
        mock_exec = self.tmp_dir / "mock-nexus-exec"
        mock_exec.write_text("#!/bin/sh\nprintf 'POD_EXEC:%s\\n' \"$*\"\n", encoding="utf-8")
        os.chmod(mock_exec, 0o755)

        shells = [s for s in (shutil.which("zsh"), shutil.which("bash")) if s]
        self.assertTrue(shells, "expected at least zsh or bash for routing-zshrc verification")

        for shell_bin in shells:
            if verdicts_file.exists():
                verdicts_file.unlink()
            script = f"""
set -eu
export NEXUS_ROUTING_JUDGE=table-only
export NEXUS_VERDICTS_FILE={str(verdicts_file)!r}
export NEXUS_CPU_DEMOTE_MS=2000
export NEXUS_EXEC_BIN={str(mock_exec)!r}
. {str(zshrc)!r}

printf 'DEC_LS=%s\\n' "$(nexus_route_decide ls)"
printf 'DEC_PI=%s\\n' "$(nexus_route_decide pi)"
printf 'DEC_CODEX=%s\\n' "$(nexus_route_decide codex)"
printf 'DEC_GIT=%s\\n' "$(nexus_route_decide git)"
printf 'DEC_CARGO=%s\\n' "$(nexus_route_decide cargo)"
printf 'DEC_UNKNOWN=%s\\n' "$(nexus_route_decide totally-unknown-binary-4c)"

# Fast timing (<= 2000ms) must NOT demote ls.
nexus_route_record_timing ls 150
printf 'DEC_LS_FAST=%s\\n' "$(nexus_route_decide ls)"

# Slow timing (> 2000ms) MUST auto-demote ls to pod in /work/.tabsplit/verdicts.
nexus_route_record_timing ls 2500
printf 'DEC_LS_DEMOTED=%s\\n' "$(nexus_route_decide ls)"

# r() routes known pod + unknown commands via nexus-exec (zero ssh).
printf 'RUN_POD=%s\\n' "$(r unknown-build-tool --flag)"
printf 'RUN_TAB=%s\\n' "$(r echo hello-tab)"

# Live r() CPU auto-demotion with 40ms threshold: first call runs in tab, second routes to pod.
NEXUS_CPU_DEMOTE_MS=40
NEXUS_ROUTE_TAB_CMDS="$NEXUS_ROUTE_TAB_CMDS sleep "
r sleep 0.1
printf 'DEC_SLEEP_AFTER=%s\\n' "$(nexus_route_decide sleep)"
"""
            res = subprocess.run([shell_bin, "-c", script], capture_output=True, text=True, timeout=15.0)
            self.assertEqual(res.returncode, 0, f"routing-zshrc failed under {shell_bin}: {res.stderr}")
            kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines() if "=" in line)
            self.assertEqual(kv["DEC_LS"], "tab", shell_bin)
            self.assertEqual(kv["DEC_PI"], "pod", shell_bin)
            self.assertEqual(kv["DEC_CODEX"], "pod", shell_bin)
            self.assertEqual(kv["DEC_GIT"], "pod", shell_bin)
            self.assertEqual(kv["DEC_CARGO"], "pod", shell_bin)
            self.assertEqual(kv["DEC_UNKNOWN"], "pod", shell_bin)
            self.assertEqual(kv["DEC_LS_FAST"], "tab", shell_bin)
            self.assertEqual(kv["DEC_LS_DEMOTED"], "pod", shell_bin)
            self.assertIn("POD_EXEC:--cwd", kv["RUN_POD"], shell_bin)
            self.assertIn("unknown-build-tool --flag", kv["RUN_POD"], shell_bin)
            self.assertEqual(kv["RUN_TAB"], "hello-tab", shell_bin)
            self.assertEqual(kv["DEC_SLEEP_AFTER"], "pod", shell_bin)
            cache_text = verdicts_file.read_text(encoding="utf-8")
            self.assertIn("ls pod", cache_text)
            self.assertIn("sleep pod", cache_text)

    def test_build_image_sh_offline_sha256_bundle_verification(self) -> None:
        build_sh = WORKBENCH_DIR / "build-image.sh"
        ok = subprocess.run(
            ["sh", str(build_sh), "--desktop", "--verify-bundle-only"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(ok.returncode, 0, f"default desktop bundle SHA-256 verify failed: {ok.stderr}")
        self.assertIn("verified", ok.stdout)

        # Tampering with a baked static asset MUST fail closed.
        tampered = self.tmp_dir / "tampered-bundle"
        shutil.copytree(DESKTOP_DIR / "static", tampered)
        (tampered / "loader.js").write_text("// tampered payload\n", encoding="utf-8")
        bad = subprocess.run(
            ["sh", str(build_sh), "--desktop", "--bundle-dir", str(tampered), "--verify-bundle-only"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertNotEqual(bad.returncode, 0, "tampered desktop bundle must fail SHA-256 verification")
        self.assertIn("sha256 mismatch", bad.stderr)

        # L9: Unlisted extra file and symlink inside desktop bundle MUST also fail closed.
        extra_dir = self.tmp_dir / "extra-file-bundle"
        shutil.copytree(DESKTOP_DIR / "static", extra_dir)
        (extra_dir / "rogue.js").write_text("alert(1);\n", encoding="utf-8")
        bad_extra = subprocess.run(
            ["sh", str(build_sh), "--desktop", "--bundle-dir", str(extra_dir), "--verify-bundle-only"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertNotEqual(bad_extra.returncode, 0, "unlisted extra file in bundle must fail closed")
        self.assertIn("mismatch", bad_extra.stderr)

        sym_dir = self.tmp_dir / "symlink-bundle"
        shutil.copytree(DESKTOP_DIR / "static", sym_dir)
        os.symlink("/etc/hosts", sym_dir / "bad-link")
        bad_sym = subprocess.run(
            ["sh", str(build_sh), "--desktop", "--bundle-dir", str(sym_dir), "--verify-bundle-only"],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertNotEqual(bad_sym.returncode, 0, "symlink inside bundle must fail closed")
        self.assertIn("symlink", bad_sym.stderr)

    def test_r1_m1_9p_tsymlink_trenameat_tlcreate_and_walk_depth_refused(self) -> None:
        """Regression test for R1-M1 + L6: Tsymlink+Trenameat escape, stale dir-fid swap, walk cap, symlink loop."""
        work_root = self.tmp_dir / "work-jail"
        work_root.mkdir(parents=True, exist_ok=True)
        outside_dir = self.tmp_dir / "outside-etc"
        outside_dir.mkdir(parents=True, exist_ok=True)
        (outside_dir / "secret.txt").write_text("TOP_SECRET\n", encoding="utf-8")

        srv = NineP2000LServer(work_root)
        try:
            client = NineP2000LClient(srv.handle_packet)
            # R1-H2: msize negotiation strictly caps at P9_MAX_MSIZE (512 KiB < MAX_FRAME_BYTES - 5).
            neg_msize, ver = client.version(2 * 1024 * 1024)
            self.assertEqual(ver, P9_VERSION)
            self.assertEqual(neg_msize, P9_MAX_MSIZE)
            self.assertLessEqual(P9_MAX_MSIZE, MAX_FRAME_BYTES - 5)

            root_fid = client.attach()
            client.mkdir(root_fid, "a")
            fid_a, _ = client.walk(root_fid, ["a"])

            # 1. Exact R1-M1 attack step 1: `Tsymlink(/work/a, "L", "../outside-etc")` MUST be refused (`..` banned).
            with self.assertRaises(NinePError) as ctx_sym:
                client.symlink(fid_a, "L", "../outside-etc")
            self.assertEqual(ctx_sym.exception.linux_errno, LINUX_EPERM)

            # 2. Even if an outside/local process plants `/work/a/L -> ../outside-etc` on disk,
            #    `Trenameat(/work/a, "L", /work, "z")` MUST be refused fail-closed!
            os.symlink("../outside-etc", work_root / "a" / "L")
            with self.assertRaises(NinePError) as ctx_ren:
                client.renameat(fid_a, "L", root_fid, "z")
            self.assertEqual(ctx_ren.exception.linux_errno, LINUX_EPERM)

            # 3. Stale directory fid swapped on disk into a symlink to outside_dir: Tlcreate MUST fail EPERM!
            client.mkdir(root_fid, "swapped")
            fid_swapped, _ = client.walk(root_fid, ["swapped"])
            os.rmdir(work_root / "swapped")
            os.symlink(str(outside_dir), work_root / "swapped")
            with self.assertRaises(NinePError) as ctx_lcreate:
                client.lcreate(fid_swapped, "secret.txt", P9_DOTL_RDONLY, 0o644)
            self.assertEqual(ctx_lcreate.exception.linux_errno, LINUX_EPERM)

            # 4. L6: Twalk depth cap (`nwname > 16`) fails EINVAL; symlink loop fails cleanly without crashing.
            with self.assertRaises(NinePError) as ctx_depth:
                client.walk(root_fid, ["a"] * 17)
            self.assertEqual(ctx_depth.exception.linux_errno, LINUX_EINVAL)

            os.symlink("loop_b", work_root / "loop_a")
            os.symlink("loop_a", work_root / "loop_b")
            with self.assertRaises(NinePError):
                fid_loop, _ = client.walk(root_fid, ["loop_a"])
                client.lopen(fid_loop, P9_DOTL_RDONLY)
        finally:
            srv.close()

    def test_r1_m2_and_m3_exec_disconnect_kills_pgid_and_sigchld_reaper_preserves_exit_codes(self) -> None:
        """Regression test for R1-M2 (exec disconnect cleanup) & R1-M3 (PID-1 SIGCHLD reaper)."""
        import signal as _sig

        # R1-M3: Install the real PID-1 SIGCHLD reaper and verify exec exit codes are NEVER stolen!
        prev_sigchld = _sig.getsignal(_sig.SIGCHLD)
        _install_sigchld_reaper()
        try:
            async def _run_exit_code_check(expected_rc: int, use_tty: bool) -> int:
                work = self.tmp_dir / f"work-rc-{expected_rc}-{int(use_tty)}"
                work.mkdir(parents=True, exist_ok=True)
                in_q: asyncio.Queue[tuple[int, bytes] | None] = asyncio.Queue()
                await in_q.put(
                    (
                        EXEC_START,
                        json.dumps(
                            {"argv": [sys.executable, "-c", f"import sys; sys.exit({expected_rc})"], "tty": use_tty}
                        ).encode("utf-8"),
                    )
                )
                got_rc: int | None = None

                async def _recv() -> tuple[int, bytes] | None:
                    return await in_q.get()

                async def _send(mtype: int, payload: bytes) -> None:
                    nonlocal got_rc
                    if mtype == EXEC_EXIT and len(payload) == 4:
                        (got_rc,) = struct.unpack("!i", payload)

                await run_exec_channel(work, "slot-rc", _recv, _send)
                assert got_rc is not None
                return got_rc

            self.assertEqual(asyncio.run(_run_exit_code_check(37, False)), 37)
            self.assertEqual(asyncio.run(_run_exit_code_check(73, True)), 73)
        finally:
            _sig.signal(_sig.SIGCHLD, prev_sigchld)

        # R1-M2: Abrupt WS disconnect on real SessionAgentServer /exec kills entire PGID & frees client slot!
        async def _run_disconnect_cleanup() -> None:
            secret = secrets.token_hex(32)
            work = self.tmp_dir / "work-disconnect"
            work.mkdir(parents=True, exist_ok=True)
            agent = SessionAgentServer(
                host="127.0.0.1",
                port=0,
                secret=secret,
                work_dir=work,
                backend_mode="local-pty",
            )
            await agent.start()
            try:
                owner_hash = compute_owner_sub_hash("alice-sub-001")
                sid = "tui-deadbeef01"
                ts_str = str(int(time.time()))
                nonce = secrets.token_hex(16)
                sig = compute_agent_signature(secret, ts_str, nonce, sid, owner_hash, channel="exec")
                hdrs = {
                    "X-Nexus-Agent-Timestamp": ts_str,
                    "X-Nexus-Agent-Nonce": nonce,
                    "X-Nexus-Agent-Signature": sig,
                    "X-Nexus-Session-Id": sid,
                    "X-Nexus-Owner-Hash": owner_hash,
                }
                pid_file = work / "child.pid"
                child_script = (
                    "import os, subprocess, sys, time; "
                    "sub = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                    f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{sub.pid}}'); "
                    "sys.stdout.write('READY\\n'); sys.stdout.flush(); "
                    "time.sleep(60)"
                )

                def _connect_and_drop() -> tuple[int, int]:
                    ws = SyncWebSocketClient.connect("127.0.0.1", agent.bound_port, "/exec", headers=hdrs)
                    ws.send_binary(
                        encode_exec_frame(
                            EXEC_START,
                            json.dumps({"argv": [sys.executable, "-c", child_script], "tty": False}).encode("utf-8"),
                        )
                    )
                    dec = ExecFrameDecoder()
                    ready_buf = bytearray()
                    while b"READY\n" not in ready_buf:
                        msg = ws.recv(timeout=5.0)
                        if msg.opcode == OP_BINARY:
                            for mtype, fpayload in dec.feed(msg.payload):
                                if mtype == EXEC_STDOUT:
                                    ready_buf.extend(fpayload)
                    p1, p2 = [int(x) for x in pid_file.read_text(encoding="utf-8").strip().split(",")]
                    # Abruptly close socket while child + grandchild are sleeping!
                    ws.sock.close()
                    return p1, p2

                p1, p2 = await asyncio.to_thread(_connect_and_drop)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    alive = []
                    for pid in (p1, p2):
                        try:
                            os.kill(pid, 0)
                            alive.append(pid)
                        except ProcessLookupError:
                            pass
                    if not alive and agent._active_clients == 0:
                        break
                    await asyncio.sleep(0.05)

                self.assertEqual(agent._active_clients, 0, "disconnected exec must release MAX_AGENT_CLIENTS slot")
                for pid in (p1, p2):
                    with self.assertRaises(ProcessLookupError, msg=f"leaked exec child PID {pid} still alive"):
                        os.kill(pid, 0)
            finally:
                await agent.shutdown()

        asyncio.run(_run_disconnect_cleanup())

    def test_r1_h1_concurrent_traffic_during_fenced_handover_and_r1_m6_continue_credits(self) -> None:
        """Regression test for R1-H1 (bidirectional concurrent traffic during fenced handover) & R1-M6 (CONTINUE refills)."""
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "10"])
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "Concurrent Handover + Credits")

        ws1 = SyncWebSocketClient.connect(
            "127.0.0.1",
            port,
            f"/desktop/ws/wisp/{sid}?epoch=1",
            headers=alice_hdrs,
        )
        ws2: SyncWebSocketClient | None = None
        try:
            mux = _SyncWispClientHelper(ws1)
            self.assertEqual(mux.connect_stream(1, "pod", 7682), "open")

            echo_code = (
                "import sys\n"
                "for line in sys.stdin:\n"
                "    sys.stdout.write(f'ECHO:{line}')\n"
                "    sys.stdout.flush()\n"
            )
            exec_dec = ExecFrameDecoder()
            mux.send_stream_data(
                1,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps({"argv": [sys.executable, "-u", "-c", echo_code], "tty": False}).encode("utf-8"),
                ),
            )

            # R1-M6 + R1-H1: Blast 150 pre-handover individual Wisp DATA packets (> 128 initial window!)
            # right up to handover WITHOUT draining replies first so server->client frames are actively
            # in flight on ws1 when bidirectional-fenced HANDOVER executes!
            for i in range(150):
                mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, f"seq-{i:04d}\n".encode("utf-8")))

            ws2 = SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{sid}?epoch=2&handover={mux.conn_id}",
                headers=alice_hdrs,
            )
            ack = mux.handover_to(ws2, new_epoch=2, bidirectional_fence=True)
            self.assertEqual(ack["migrated_streams"], [1])

            # Immediately blast 150 MORE individual Wisp DATA packets (total 300 > 256!) on ws2.
            for i in range(150, 300):
                mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, f"seq-{i:04d}\n".encode("utf-8")))
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN_EOF, b""))

            out_buf = bytearray()
            got_exit: int | None = None
            while got_exit is None:
                for mtype, fpayload in mux.recv_exec_frames(1, exec_dec, timeout=10.0):
                    if mtype == EXEC_STDOUT:
                        out_buf.extend(fpayload)
                    elif mtype == EXEC_EXIT:
                        (got_exit,) = struct.unpack("!i", fpayload)

            self.assertEqual(got_exit, 0)
            lines = out_buf.decode("utf-8").splitlines()
            expected = [f"ECHO:seq-{i:04d}" for i in range(300)]
            self.assertEqual(lines, expected, "fenced handover must preserve exact order with zero dropped/reordered lines")
            # R1-M6: Initial CONTINUE + at least 4 credit refills across 300 DATA packets + handover CONTINUE!
            self.assertGreaterEqual(
                mux.continue_counts.get(1, 0),
                5,
                f"expected Wisp CONTINUE flow-control refills across 300 packets, got {mux.continue_counts}",
            )
        finally:
            ws1.close()
            if ws2 is not None:
                ws2.close()

    def test_r1_m4_wisp_client_cap_and_idle_reaper_and_r1_m5_blocked_deadline_and_r1_h2_byte_cap(self) -> None:
        """Regression tests for R1-M4 (client cap + idle reaper), R1-M5 (blocked deadline timer), R1-H2 (byte budget)."""
        # 1. R1-M4: Per-session MAX_CLIENTS_PER_SESSION cap enforced across Wisp muxes (handover exempt!).
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "15"])
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "Cap Test")

        opened: list[tuple[SyncWebSocketClient, _SyncWispClientHelper]] = []
        ho_ws: SyncWebSocketClient | None = None
        try:
            for _ in range(MAX_CLIENTS_PER_SESSION):
                w = SyncWebSocketClient.connect(
                    "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=1", headers=alice_hdrs
                )
                opened.append((w, _SyncWispClientHelper(w)))

            # 9th fresh Wisp connection MUST fail with 429!
            with self.assertRaises(WebSocketError) as ctx_cap:
                SyncWebSocketClient.connect(
                    "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=1", headers=alice_hdrs
                )
            self.assertIn("429", str(ctx_cap.exception))

            # Handover on an existing slot while at 8/8 cap MUST STILL SUCCEED!
            first_ws, first_mux = opened[0]
            ho_ws = SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/desktop/ws/wisp/{sid}?epoch=2&handover={first_mux.conn_id}",
                headers=alice_hdrs,
            )
            ack = first_mux.handover_to(ho_ws, new_epoch=2, bidirectional_fence=True)
            self.assertEqual(ack["epoch"], 2)
            first_ws.close()
        finally:
            for w, _ in opened:
                w.close()
            if ho_ws is not None:
                ho_ws.close()

        # 2. R1-M5 (hard deadline while handle_wisp_frame blocked) & R1-H2 (byte budget throttles only offending stream).
        async def _test_deadline_and_byte_budget() -> None:
            # R1-H2: Verify strict outbound byte budget closes ONLY overflowing stream (no popleft corruption!).
            class _PausedWS:
                def __init__(self) -> None:
                    self.closed = False
                    self.sent: list[bytes] = []

                async def send_binary(self, data: bytes) -> None:
                    self.sent.append(data)

                async def send_text(self, text: str) -> None:
                    del text

                async def close(self, code: int = 1000, reason: str = "") -> None:
                    del code, reason
                    self.closed = True

            dummy_ws = _PausedWS()
            mux = WispMuxSession(
                session_id="tui-bytecap01",
                owner_sub_hash="aaaaaaaaaaaa",
                conn_id="wconn-testcap",
                epoch=1,
                active_ws=dummy_ws,  # type: ignore[arg-type]
                stream_factory=None,  # type: ignore[arg-type]
                max_outbound_bytes=2048,
                max_stream_queued_bytes=1024,
            )
            # Do NOT start writer pump so queue fills deterministically.
            ok1 = await mux.enqueue_outbound_async(encode_wisp_data(1, b"A" * 800), stream_id=1, timeout=0.05)
            self.assertTrue(ok1)
            # Second 800B chunk exceeds stream 1's 1024B budget -> returns False cleanly (ZERO popleft drop!).
            ok2 = await mux.enqueue_outbound_async(encode_wisp_data(1, b"B" * 800), stream_id=1, timeout=0.05)
            self.assertFalse(ok2)
            # Original packet #1 MUST STILL be intact at head of queue (never silently popleft-dropped!).
            self.assertEqual(len(mux._outbound_queue), 1)
            self.assertIn(b"A" * 800, mux._outbound_queue[0][1])
            # Sibling stream 2 still has budget inside 2048B mux cap!
            ok_s2 = await mux.enqueue_outbound_async(encode_wisp_data(2, b"C" * 800), stream_id=2, timeout=0.05)
            self.assertTrue(ok_s2)
            await mux.close_all()

            # R1-M5: Independent hard deadline timer fires even when stream_factory blocks for 30s!
            mgr = WispMuxManager()

            async def _blocking_factory(channel: str, stream_id: int, on_data: Any, on_close: Any) -> Any:
                del channel, stream_id, on_data, on_close
                await asyncio.sleep(30.0)
                raise RuntimeError("should be cancelled by deadline")

            # Wire a real loopback asyncio socket pair wrapped in AsyncWebSocketServerConn / SyncWebSocketClient.
            server_done = asyncio.Event()

            async def _srv(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                from ws_protocol import compute_accept_key, validate_ws_upgrade_headers

                raw_head = await reader.readuntil(b"\r\n\r\n")
                hdrs: dict[str, str] = {}
                for line in raw_head[:-4].decode("iso-8859-1").split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip()] = v.strip()
                key = validate_ws_upgrade_headers(hdrs)
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Accept: {compute_accept_key(key)}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                ws_conn = AsyncWebSocketServerConn(reader, writer)
                await serve_wisp_connection(
                    manager=mgr,
                    ws=ws_conn,
                    session_id="tui-blocked01",
                    owner_sub_hash="aaaaaaaaaaaa",
                    epoch=1,
                    handover_prev_conn_id=None,
                    stream_factory=_blocking_factory,
                    max_ws_lifetime_seconds=1,
                )
                server_done.set()

            srv = await asyncio.start_server(_srv, "127.0.0.1", 0)
            srv_port = int((srv.sockets or [])[0].getsockname()[1])
            try:
                def _client_blocked_deadline() -> tuple[bool, int | None, float]:
                    cws = SyncWebSocketClient.connect("127.0.0.1", srv_port, "/wisp")
                    t0 = time.monotonic()
                    got_exp = False
                    code: int | None = None
                    try:
                        # Consume ready + CONTINUE(0), then send CONNECT to enter 30s-blocking stream_factory!
                        _SyncWispClientHelper(cws)
                        cws.send_binary(encode_wisp_connect(1, "pod", 7682))
                        while True:
                            try:
                                msg = cws.recv(timeout=3.0)
                                if msg.opcode == OP_TEXT and json.loads(msg.text).get("type") == "auth_expired":
                                    got_exp = True
                            except WebSocketClosed as exc:
                                code = exc.code
                                break
                    finally:
                        cws.close()
                    return got_exp, code, time.monotonic() - t0

                got_exp, close_code, elapsed = await asyncio.to_thread(_client_blocked_deadline)
                self.assertTrue(got_exp, "blocked Wisp connection must still receive auth_expired at deadline")
                self.assertEqual(close_code, WS_CLOSE_AUTH_EXPIRED)
                self.assertLess(elapsed, 4.0, f"deadline took too long ({elapsed:.2f}s) while blocked")
                await asyncio.wait_for(server_done.wait(), timeout=2.0)
                self.assertFalse(mgr.has_active_for_session("tui-blocked01"))
            finally:
                srv.close()
                await srv.wait_closed()
                await mgr.shutdown()

        asyncio.run(_test_deadline_and_byte_budget())

    def test_r2_h1_h3_m2_m4_m5_m6_m7_l3_exec_9p_and_wisp_hardening(self) -> None:
        """Regression suite for Round 2 fixes: R2-H1, R2-H3, R2-M2, R2-M4, R2-M5, R2-M6, R2-M7, L3/L5."""
        import desktop.exec_9p as exec_9p_mod
        from desktop.wisp_mux import _AgentWsWispStream, _LocalExecWispStream

        # 1. R2-H1: reap_untracked_zombies() MUST NOT self-deadlock when _TRACKED_PIDS_LOCK is held!
        with exec_9p_mod._TRACKED_PIDS_LOCK:
            self.assertEqual(exec_9p_mod.reap_untracked_zombies(), [])

        # 2. L3: Tlcreate against a pre-existing FIFO inside /work MUST fail EPERM immediately without hanging!
        work_fifo = self.tmp_dir / "work-fifo"
        work_fifo.mkdir(parents=True, exist_ok=True)
        os.mkfifo(work_fifo / "trap.fifo")
        srv = NineP2000LServer(work_fifo)
        try:
            client = NineP2000LClient(srv.handle_packet)
            client.version(65536)
            root_fid = client.attach()
            with self.assertRaises(NinePError) as ctx_fifo:
                client.lcreate(root_fid, "trap.fifo", P9_DOTL_RDWR, 0o644)
            self.assertEqual(ctx_fifo.exception.linux_errno, LINUX_EPERM)
        finally:
            srv.close()

        async def _run_async_checks() -> None:
            # 3. R2-M4: Surrogate argv (UnicodeEncodeError) MUST NOT leak _SPAWN_IN_PROGRESS in pipe or PTY mode!
            for use_tty in (False, True):
                work_sur = self.tmp_dir / f"work-surrogate-{int(use_tty)}"
                work_sur.mkdir(parents=True, exist_ok=True)
                in_q: asyncio.Queue[tuple[int, bytes] | None] = asyncio.Queue()
                await in_q.put(
                    (
                        EXEC_START,
                        json.dumps({"argv": ["\udcff-bad-arg"], "tty": use_tty}).encode("utf-8"),
                    )
                )
                got_exit: int | None = None

                async def _recv_sur() -> tuple[int, bytes] | None:
                    return await in_q.get()

                async def _send_sur(mtype: int, payload: bytes) -> None:
                    nonlocal got_exit
                    if mtype == EXEC_EXIT and len(payload) == 4:
                        (got_exit,) = struct.unpack("!i", payload)

                await run_exec_channel(work_sur, "slot-sur", _recv_sur, _send_sur)
                self.assertEqual(got_exit, 127)
                self.assertEqual(exec_9p_mod._SPAWN_IN_PROGRESS, 0)

            # 4. R2-M5 & R2-M6: Async PTY exec handles large burst output with pause/resume (ZERO dropped lines!).
            work_pty = self.tmp_dir / "work-pty-burst"
            work_pty.mkdir(parents=True, exist_ok=True)
            pty_q: asyncio.Queue[tuple[int, bytes] | None] = asyncio.Queue()
            burst_script = "for i in range(400): print(f'LINE-{i:04d}-' + 'X'*60)"
            await pty_q.put(
                (
                    EXEC_START,
                    json.dumps({"argv": [sys.executable, "-c", burst_script], "tty": True}).encode("utf-8"),
                )
            )
            pty_out = bytearray()
            pty_exit: int | None = None

            async def _recv_pty() -> tuple[int, bytes] | None:
                return await pty_q.get()

            async def _send_pty(mtype: int, payload: bytes) -> None:
                nonlocal pty_exit
                if mtype == EXEC_STDOUT:
                    await asyncio.sleep(0.0005)
                    pty_out.extend(payload)
                elif mtype == EXEC_EXIT and len(payload) == 4:
                    (pty_exit,) = struct.unpack("!i", payload)

            await run_exec_channel(work_pty, "slot-pty", _recv_pty, _send_pty)
            self.assertEqual(pty_exit, 0)
            decoded_pty = pty_out.decode("utf-8", errors="replace")
            for idx in (0, 1, 127, 255, 398, 399):
                self.assertIn(f"LINE-{idx:04d}-", decoded_pty)

            # 5. R2-H3 & R2-M2: THROTTLED closes upstream WS + exec task with SINGLE CLOSE; control overflow closes 1008.
            class _RecWS:
                def __init__(self) -> None:
                    self.closed = False
                    self.close_codes: list[int] = []
                    self.sent: list[bytes] = []

                async def send_binary(self, data: bytes) -> None:
                    self.sent.append(data)

                async def send_text(self, text: str) -> None:
                    del text

                async def close(self, code: int = 1000, reason: str = "") -> None:
                    del reason
                    self.closed = True
                    self.close_codes.append(code)

            class _FakeUpstreamAgentWS:
                def __init__(self) -> None:
                    self.closed = False
                    self.close_calls = 0
                    self._emitted = False

                async def recv(self) -> Any:
                    if not self._emitted:
                        self._emitted = True
                        return type("Msg", (), {"opcode": OP_BINARY, "payload": b"Z" * 128})()
                    await asyncio.sleep(30.0)
                    raise WebSocketClosed(1000, "")

                async def send_binary(self, data: bytes) -> None:
                    del data

                async def close(self, code: int = 1000, reason: str = "") -> None:
                    del code, reason
                    self.closed = True
                    self.close_calls += 1

            rec_ws = _RecWS()
            mux = WispMuxSession(
                session_id="tui-r2h301",
                owner_sub_hash="aaaaaaaaaaaa",
                conn_id="wconn-r2h3",
                epoch=1,
                active_ws=rec_ws,  # type: ignore[arg-type]
                stream_factory=None,  # type: ignore[arg-type]
                max_outbound_bytes=64,
                max_stream_queued_bytes=64,
                max_control_queue_bytes=48,
                outbound_backpressure_timeout=0.05,
            )
            # Pre-fill data budget so next stream data immediately times out & triggers THROTTLED!
            ok_fill = await mux.enqueue_outbound_async(encode_wisp_data(99, b"P" * 50), stream_id=99, timeout=0.05)
            self.assertTrue(ok_fill)

            try:
                fake_agent_ws = _FakeUpstreamAgentWS()
                agent_stream = _AgentWsWispStream(
                    1,
                    fake_agent_ws,  # type: ignore[arg-type]
                    mux._on_stream_data,
                    mux._on_stream_closed,
                )
                mux.streams[1] = agent_stream

                work_throt = self.tmp_dir / "work-throt"
                work_throt.mkdir(parents=True, exist_ok=True)
                exec_stream = _LocalExecWispStream(
                    2,
                    work_throt,
                    "slot-throt",
                    None,
                    None,
                    mux._on_stream_data,
                    mux._on_stream_closed,
                )
                mux.streams[2] = exec_stream
                await exec_stream.write(
                    encode_exec_frame(
                        EXEC_START,
                        json.dumps(
                            {
                                "argv": [
                                    sys.executable,
                                    "-c",
                                    "import sys, time; sys.stdout.write('Q'*200); sys.stdout.flush(); time.sleep(30)",
                                ],
                                "tty": False,
                            }
                        ).encode("utf-8"),
                    )
                )

                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if fake_agent_ws.closed and exec_stream._task.done() and not mux._bg_close_tasks:
                        break
                    await asyncio.sleep(0.02)

                self.assertTrue(fake_agent_ws.closed, "R2-H3: throttled _AgentWsWispStream must close upstream WS")
                self.assertGreaterEqual(fake_agent_ws.close_calls, 1)
                self.assertTrue(exec_stream._task.done(), "R2-H3: throttled _LocalExecWispStream must stop exec task")
                self.assertNotIn(1, mux.streams)
                self.assertNotIn(2, mux.streams)

                # Count THROTTLED CLOSE packets emitted per stream — must be EXACTLY 1 each (no duplicates)!
                close_reasons: dict[int, list[int]] = {}
                for _sid, pkt, is_ctrl in mux._outbound_queue:
                    if is_ctrl:
                        pt, sid_p, pl = decode_wisp_packet(pkt)
                        if pt == WISP_PKT_CLOSE:
                            close_reasons.setdefault(sid_p, []).append(pl[0])
                self.assertEqual(close_reasons.get(1), [WISP_CLOSE_THROTTLED])
                self.assertEqual(close_reasons.get(2), [WISP_CLOSE_THROTTLED])

                # R2-M2: Exceeding max_control_queue_bytes (48B) MUST close active_ws with 1008 fail-closed!
                overflow_hit = False
                for i in range(20):
                    ok_c = await mux.enqueue_outbound_async(
                        encode_wisp_close(100 + i, WISP_CLOSE_BLOCKED), is_control=True
                    )
                    if not ok_c:
                        overflow_hit = True
                        break
                self.assertTrue(overflow_hit, "R2-M2: control queue must fail closed above max_control_queue_bytes")
                await asyncio.sleep(0.05)
                self.assertTrue(rec_ws.closed)
                self.assertIn(1008, rec_ws.close_codes)
            finally:
                await mux.close_all()

            # 6. R2-M7: Stalled exec child stdin overflow on SessionAgentServer /exec closes WS 1008 & kills PGID!
            secret = secrets.token_hex(32)
            work_ov = self.tmp_dir / "work-stdin-overflow"
            work_ov.mkdir(parents=True, exist_ok=True)
            agent = SessionAgentServer(
                host="127.0.0.1",
                port=0,
                secret=secret,
                work_dir=work_ov,
                backend_mode="local-pty",
            )
            await agent.start()
            try:
                owner_hash = compute_owner_sub_hash("alice-sub-001")
                sid = "tui-ovflow01"
                ts_str = str(int(time.time()))
                nonce = secrets.token_hex(16)
                sig = compute_agent_signature(secret, ts_str, nonce, sid, owner_hash, channel="exec")
                hdrs = {
                    "X-Nexus-Agent-Timestamp": ts_str,
                    "X-Nexus-Agent-Nonce": nonce,
                    "X-Nexus-Agent-Signature": sig,
                    "X-Nexus-Session-Id": sid,
                    "X-Nexus-Owner-Hash": owner_hash,
                }
                pid_file = work_ov / "stalled.pid"
                stalled_script = (
                    "import os, sys, time; "
                    f"open({str(pid_file)!r}, 'w').write(str(os.getpid())); "
                    "sys.stdout.write('STARTED\\n'); sys.stdout.flush(); "
                    "time.sleep(60)"
                )

                def _flood_stdin() -> tuple[int, int | None]:
                    ws_c = SyncWebSocketClient.connect("127.0.0.1", agent.bound_port, "/exec", headers=hdrs)
                    try:
                        ws_c.send_binary(
                            encode_exec_frame(
                                EXEC_START,
                                json.dumps({"argv": [sys.executable, "-c", stalled_script], "tty": False}).encode(
                                    "utf-8"
                                ),
                            )
                        )
                        dec = ExecFrameDecoder()
                        buf = bytearray()
                        while b"STARTED\n" not in buf:
                            m = ws_c.recv(timeout=5.0)
                            if m.opcode == OP_BINARY:
                                for mt, pl in dec.feed(m.payload):
                                    if mt == EXEC_STDOUT:
                                        buf.extend(pl)
                        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                        # Send > 256 individual WS binary packets ignoring credits so 256-packet queue overflows!
                        pkt_frame = encode_exec_frame(EXEC_STDIN, b"A" * 4096)
                        close_code: int | None = None
                        try:
                            for _ in range(280):
                                ws_c.send_binary(pkt_frame)
                            while True:
                                ws_c.recv(timeout=3.0)
                        except WebSocketClosed as exc:
                            close_code = exc.code
                        except (OSError, WebSocketError):
                            close_code = 1008
                        return child_pid, close_code
                    finally:
                        ws_c.close()

                child_pid, close_code = await asyncio.to_thread(_flood_stdin)
                self.assertEqual(close_code, 1008)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        if agent._active_clients == 0:
                            break
                    await asyncio.sleep(0.05)
                self.assertEqual(agent._active_clients, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                await agent.shutdown()

        asyncio.run(_run_async_checks())

    def test_r2_h2_m1_m3_l1_l8_fenced_handover_fail_closed_retry_and_conflict(self) -> None:
        """Regression suite for R2-H2 (fail-closed fence + retry), R2-M1 (writer restart), R2-M3, L1 (409), L8."""
        # 1. L8 / R2-H2: Static verification of desktop.js fence close-code & auth_expired guards.
        js_src = (DESKTOP_DIR / "ui" / "desktop.js").read_text(encoding="utf-8")
        self.assertIn("ev.code === 4000 && ev.wasClean", js_src)
        self.assertIn("if (this.retired || this.waitingServerFence", js_src)
        self.assertIn("this.scheduleReconnect()", js_src)

        # 2. Live broker proof: L1 (409 concurrent pending handover) + R2-H2 (timeout fail-closed + abort-after-fence retry).
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "30"])
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "R2 Handover Fail-Closed")

        ws1 = SyncWebSocketClient.connect("127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=1", headers=alice_hdrs)
        ws_pend: SyncWebSocketClient | None = None
        ws_bad: SyncWebSocketClient | None = None
        ws_ok: SyncWebSocketClient | None = None
        ws_ok2: SyncWebSocketClient | None = None
        try:
            mux = _SyncWispClientHelper(ws1)
            self.assertEqual(mux.connect_stream(1, "pod", 7682), "open")
            echo_code = (
                "import sys\n"
                "for line in sys.stdin:\n"
                "    sys.stdout.write('R2:' + line)\n"
                "    sys.stdout.flush()\n"
            )
            exec_dec = ExecFrameDecoder()
            mux.send_stream_data(
                1,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps({"argv": [sys.executable, "-u", "-c", echo_code], "tty": False}).encode("utf-8"),
                ),
            )

            # L1: Open a pending handover socket (epoch=2) and leave it awaiting HANDOVER; 2nd concurrent MUST get 409!
            ws_pend = SyncWebSocketClient.connect(
                "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=2&handover={mux.conn_id}", headers=alice_hdrs
            )
            with self.assertRaises(WebSocketError) as ctx_409:
                SyncWebSocketClient.connect(
                    "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=3&handover={mux.conn_id}", headers=alice_hdrs
                )
            self.assertIn("409", str(ctx_409.exception))

            # R2-H2: Send HANDOVER(client_fence=True) on ws_pend WITHOUT sending handover_client_fence on ws1 ->
            # broker MUST fail closed with 4403 after 2s timeout and NEVER swap or tear down ws1!
            ws_pend.send_text(
                json.dumps(
                    {
                        "type": "HANDOVER",
                        "prev_conn_id": mux.conn_id,
                        "epoch": 2,
                        "client_fence": True,
                    }
                )
            )
            got_code: int | None = None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    ws_pend.recv(timeout=max(0.1, deadline - time.monotonic()))
                except WebSocketClosed as exc:
                    got_code = exc.code
                    break
            self.assertEqual(got_code, 4403, "missing client fence MUST fail closed with 4403, not swap!")
            ws_pend.close()
            ws_pend = None

            # ws1 MUST still be alive and serving stream 1!
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, b"after-timeout\n"))
            out_a = bytearray()
            while b"R2:after-timeout\n" not in out_a:
                for mt, pl in mux.recv_exec_frames(1, exec_dec, timeout=5.0):
                    if mt == EXEC_STDOUT:
                        out_a.extend(pl)

            # R2-H2 (abort AFTER client fence): send handover_client_fence(epoch=3) on ws1, then send mismatched
            # HANDOVER on ws_bad so handover fails -> ws1 MUST resume reading (NOT break/teardown mux)!
            ws_bad = SyncWebSocketClient.connect(
                "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=3&handover={mux.conn_id}", headers=alice_hdrs
            )
            ws1.send_text(json.dumps({"type": "handover_client_fence", "epoch": 3}))
            ws_bad.send_text(
                json.dumps({"type": "HANDOVER", "prev_conn_id": "wrong-id", "epoch": 3, "client_fence": True})
            )
            bad_code: int | None = None
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    ws_bad.recv(timeout=max(0.1, deadline - time.monotonic()))
                except WebSocketClosed as exc:
                    bad_code = exc.code
                    break
            self.assertEqual(bad_code, 4403)
            ws_bad.close()
            ws_bad = None

            # ws1 MUST immediately keep serving stream 1 after failed fenced handover!
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, b"after-fence-abort\n"))
            out_b = bytearray()
            while b"R2:after-fence-abort\n" not in out_b:
                for mt, pl in mux.recv_exec_frames(1, exec_dec, timeout=5.0):
                    if mt == EXEC_STDOUT:
                        out_b.extend(pl)

            # Retry fenced handover on epoch=3 and THEN chain epoch=4 (proving L1 reservation released cleanly!).
            ws_ok = SyncWebSocketClient.connect(
                "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=3&handover={mux.conn_id}", headers=alice_hdrs
            )
            ack3 = mux.handover_to(ws_ok, new_epoch=3, bidirectional_fence=True)
            self.assertEqual(ack3["migrated_streams"], [1])

            ws_ok2 = SyncWebSocketClient.connect(
                "127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=4&handover={mux.conn_id}", headers=alice_hdrs
            )
            ack4 = mux.handover_to(ws_ok2, new_epoch=4, bidirectional_fence=True)
            self.assertEqual(ack4["migrated_streams"], [1])

            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN, b"after-retry-chain\n"))
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN_EOF, b""))
            out_c = bytearray()
            got_rc: int | None = None
            while got_rc is None:
                for mt, pl in mux.recv_exec_frames(1, exec_dec, timeout=5.0):
                    if mt == EXEC_STDOUT:
                        out_c.extend(pl)
                    elif mt == EXEC_EXIT:
                        (got_rc,) = struct.unpack("!i", pl)
            self.assertEqual(got_rc, 0)
            self.assertIn(b"R2:after-retry-chain\n", out_c)
        finally:
            for sock_c in (ws1, ws_pend, ws_bad, ws_ok, ws_ok2):
                if sock_c is not None:
                    sock_c.close()

        # 3. R2-M3 (bounded inbound_lock in execute_handover) & R2-M1 (writer restart on swap).
        async def _unit_m1_m3() -> None:
            import desktop.wisp_mux as wisp_mod

            class _MemWS:
                def __init__(self) -> None:
                    self.closed = False
                    self.binaries: list[bytes] = []
                    self.texts: list[str] = []

                async def send_binary(self, data: bytes) -> None:
                    self.binaries.append(data)

                async def send_text(self, text: str) -> None:
                    self.texts.append(text)

                async def close(self, code: int = 1000, reason: str = "") -> None:
                    del code, reason
                    self.closed = True

            mgr = WispMuxManager()
            old_ws = _MemWS()
            new_ws = _MemWS()
            mux_u = await mgr.create_session(
                session_id="tui-m1m301",
                owner_sub_hash="aaaaaaaaaaaa",
                epoch=1,
                ws=old_ws,  # type: ignore[arg-type]
                stream_factory=None,  # type: ignore[arg-type]
            )
            orig_in_to = wisp_mod.HANDOVER_INBOUND_LOCK_TIMEOUT_SECONDS
            wisp_mod.HANDOVER_INBOUND_LOCK_TIMEOUT_SECONDS = 0.1
            try:
                # R2-M3: Holding inbound_lock MUST cause execute_handover to fail closed with PermissionError promptly!
                async with mux_u.inbound_lock:
                    with self.assertRaises(PermissionError):
                        await mgr.execute_handover(
                            mux_u,
                            prev_conn_id=mux_u.conn_id,
                            new_epoch=2,
                            new_ws=new_ws,  # type: ignore[arg-type]
                            wait_client_fence=False,
                        )
                self.assertIs(mux_u.active_ws, old_ws)

                # R2-M1: Simulate old_ws dropping and killing _writer_task BEFORE swap -> swap MUST restart writer
                # and deliver the queued packet onto new_ws with zero dropped bytes!
                old_ws.closed = True
                pkt = encode_wisp_data(1, b"survive-writer-restart")
                await mux_u.enqueue_outbound_async(pkt, stream_id=1)
                await asyncio.sleep(0.05)
                assert mux_u._writer_task is not None
                self.assertTrue(mux_u._writer_task.done(), "writer should exit when active socket closed outside handover")
                await mgr.execute_handover(
                    mux_u,
                    prev_conn_id=mux_u.conn_id,
                    new_epoch=2,
                    new_ws=new_ws,  # type: ignore[arg-type]
                    wait_client_fence=False,
                )
                deadline = time.monotonic() + 2.0
                while pkt not in new_ws.binaries and time.monotonic() < deadline:
                    await asyncio.sleep(0.02)
                self.assertIn(pkt, new_ws.binaries, "R2-M1: restarted writer MUST deliver queued packet onto new_ws")
            finally:
                wisp_mod.HANDOVER_INBOUND_LOCK_TIMEOUT_SECONDS = orig_in_to
                await mgr.shutdown()

        asyncio.run(_unit_m1_m3())

    def test_r3_m1_bulk_stdin_upload_credit_flow_and_r3_m2_early_stdin_close(self) -> None:
        """Regression suite for R3-M1 (bulk upload credit flow + 4 MiB byte cap) & R3-M2 (early stdin close) + L-a/L-d."""
        import hashlib
        from desktop.exec_9p import BoundedExecInputQueue, EXEC_STDIN_MAX_BYTES

        # 1. R3-M1 byte cap: BoundedExecInputQueue refuses > 4 MiB even with < 256 frames!
        async def _check_byte_cap_and_la() -> None:
            q = BoundedExecInputQueue(max_frames=256, max_bytes=1024 * 1024)
            chunk = b"B" * (256 * 1024)
            for _ in range(4):
                q.put_nowait((EXEC_STDIN, chunk), pkt_credit=1)
            with self.assertRaises(asyncio.QueueFull):
                q.put_nowait((EXEC_STDIN, chunk), pkt_credit=1)

            # L-a: If old_ws.send_text(server_fence) silently marks old_ws.closed=True (swallowing ConnectionError),
            # execute_handover MUST still fail closed with PermissionError and NOT swap active_ws!
            class _SwallowCloseWS:
                def __init__(self) -> None:
                    self.closed = False

                async def send_binary(self, data: bytes) -> None:
                    del data

                async def send_text(self, text: str) -> None:
                    if "handover_server_fence" in text:
                        self.closed = True

                async def close(self, code: int = 1000, reason: str = "") -> None:
                    del code, reason
                    self.closed = True

            mgr = WispMuxManager()
            old_ws = _SwallowCloseWS()
            new_ws = _SwallowCloseWS()
            mux = await mgr.create_session(
                session_id="tui-la0001",
                owner_sub_hash="aaaaaaaaaaaa",
                epoch=1,
                ws=old_ws,  # type: ignore[arg-type]
                stream_factory=None,  # type: ignore[arg-type]
            )
            try:
                mux.signal_client_fence(2)
                with self.assertRaises(PermissionError):
                    await mgr.execute_handover(
                        mux,
                        prev_conn_id=mux.conn_id,
                        new_epoch=2,
                        new_ws=new_ws,  # type: ignore[arg-type]
                        wait_client_fence=True,
                    )
                self.assertIs(mux.active_ws, old_ws)
            finally:
                await mgr.shutdown()

        asyncio.run(_check_byte_cap_and_la())

        # 2. R3-M1 bulk upload (`sleep 0.25; cat > /work/bulk.bin` with 5.5 MiB / ~352 chunks) +
        #    R3-M2 early stdin close (`head -1` receiving 512 KiB stdin) through live broker + `nexus-exec`!
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "30"])
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "R3 Bulk + Early Close")
        wisp_url = f"ws://127.0.0.1:{port}/desktop/ws/wisp/{sid}?epoch=1"

        bulk_payload = (b"0123456789abcdef" * 1024) * 352  # 5.5 MiB (~352 x 16 KiB Wisp DATA chunks > 256!)
        expected_sha = hashlib.sha256(bulk_payload).hexdigest()

        bulk_cmd = (
            "import hashlib, sys, time; "
            "time.sleep(0.25); "
            "data = sys.stdin.buffer.read(); "
            "open('bulk.bin', 'wb').write(data); "
            "sys.stdout.write(f'{len(data)}:{hashlib.sha256(data).hexdigest()}\\n')"
        )
        res_bulk = subprocess.run(
            [
                sys.executable,
                str(DESKTOP_DIR / "nexus-exec"),
                "--wisp-ws",
                wisp_url,
                "--origin",
                _origin_for(port),
                "--header",
                "X-Forwarded-User:alice-sub-001",
                "--header",
                "X-Forwarded-Groups:developer",
                "--stdio",
                "--",
                sys.executable,
                "-c",
                bulk_cmd,
            ],
            input=bulk_payload,
            capture_output=True,
            timeout=25.0,
        )
        self.assertEqual(
            res_bulk.returncode,
            0,
            f"R3-M1 bulk upload failed (rc={res_bulk.returncode}): stderr={res_bulk.stderr!r}",
        )
        self.assertEqual(res_bulk.stdout.decode("utf-8").strip(), f"{len(bulk_payload)}:{expected_sha}")

        # 3. R3-M2: Child reads only 1 line and closes stdin while 512 KiB is streamed -> MUST exit 0 with intact line!
        early_stdin = b"".join(f"line-{i:05d}\n".encode("ascii") for i in range(45000))
        early_cmd = (
            "import sys, time; "
            "first = sys.stdin.readline(); "
            "sys.stdin.close(); "
            "time.sleep(0.1); "
            "sys.stdout.write('FIRST:' + first); "
            "sys.stdout.flush()"
        )
        res_early = subprocess.run(
            [
                sys.executable,
                str(DESKTOP_DIR / "nexus-exec"),
                "--wisp-ws",
                wisp_url,
                "--origin",
                _origin_for(port),
                "--header",
                "X-Forwarded-User:alice-sub-001",
                "--header",
                "X-Forwarded-Groups:developer",
                "--stdio",
                "--",
                sys.executable,
                "-c",
                early_cmd,
            ],
            input=early_stdin,
            capture_output=True,
            timeout=15.0,
        )
        self.assertEqual(
            res_early.returncode,
            0,
            f"R3-M2 early stdin close must exit 0 (not SIGKILL): rc={res_early.returncode}, stderr={res_early.stderr!r}",
        )
        self.assertEqual(res_early.stdout, b"FIRST:line-00000\n")

        # 4. R3-M1 over full KubernetesWarmPoolBackend -> SessionAgentServer `/exec` (verifies `stream_consumed` credit bridge)!
        async def _k8s_bulk_upload() -> None:
            k8s_root = self.tmp_dir / "k8s-r3-bulk"
            k8s_root.mkdir(parents=True, exist_ok=True)
            transport = _MockK8sDesktopTransport(k8s_root)
            transport.bind_loop(asyncio.get_running_loop())
            pod_cfg = SessionPodConfig(
                image=BUILT_DESKTOP_IMAGE,
                agent_port=7682,
                runtime_class_name="",
                task_label="",
            )
            backend = KubernetesWarmPoolBackend(
                namespace="workbench",
                pod_config=pod_cfg,
                warm_pool_size=1,
                transport=transport,
            )
            auth = Authenticator(dev_login=False, allowed_roles=("developer",))
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                base_path="/terminal",
                desktop_enabled=True,
                desktop_path="/desktop/",
                max_ws_lifetime_seconds=30,
            )
            await broker.start()
            try:
                bport = broker.bound_port
                bbase = f"http://127.0.0.1:{bport}"
                hdrs = _alice_headers(bport)
                st_c, _, body_c = await asyncio.to_thread(
                    _http_req, f"{bbase}/desktop/api/sessions", method="POST", headers=hdrs, body={"title": "K8s Bulk"}
                )
                self.assertEqual(st_c, 201)
                ksid = str(json.loads(body_c.decode("utf-8"))["session_id"])

                def _run_k8s_cli() -> subprocess.CompletedProcess[bytes]:
                    return subprocess.run(
                        [
                            sys.executable,
                            str(DESKTOP_DIR / "nexus-exec"),
                            "--wisp-ws",
                            f"ws://127.0.0.1:{bport}/desktop/ws/wisp/{ksid}?epoch=1",
                            "--origin",
                            _origin_for(bport),
                            "--header",
                            "X-Forwarded-User:alice-sub-001",
                            "--header",
                            "X-Forwarded-Groups:developer",
                            "--stdio",
                            "--",
                            sys.executable,
                            "-c",
                            bulk_cmd,
                        ],
                        input=bulk_payload,
                        capture_output=True,
                        timeout=25.0,
                    )

                res_k8s = await asyncio.to_thread(_run_k8s_cli)
                self.assertEqual(
                    res_k8s.returncode,
                    0,
                    f"R3-M1 k8s/session_agent bulk upload failed: rc={res_k8s.returncode}, stderr={res_k8s.stderr!r}",
                )
                self.assertEqual(res_k8s.stdout.decode("utf-8").strip(), f"{len(bulk_payload)}:{expected_sha}")
                self.assertEqual(EXEC_STDIN_MAX_BYTES, 8 * 1024 * 1024)
            finally:
                await broker.shutdown()
                await transport.shutdown_agents()

        asyncio.run(_k8s_bulk_upload())

    def test_r4_m1_multi_frame_64k_wisp_packets_and_r4_m2_agent_ws_bulk_upload_sleep(self) -> None:
        """Regression suite for R4-M1 + R5-M1 (96 x ~64 KiB multi-frame Wisp packets + refill + >64 KiB refusal) & R4-M2."""
        import hashlib
        from desktop.wisp_mux import WISP_CLOSE_INVALID_INFO

        # 1. R4-M1 + R5-M1: Compliant Wisp sender sends 96 x ~64 KiB Wisp DATA packets (> 64 initial credits!),
        #    each packing 4 x 16300 B exec frames (384 sub-frames / ~6.0 MiB total), honoring CONTINUE credits
        #    across a 1.8 s child sleep (> 1.5 s stall cap) -> exercises real CONTINUE refills with ZERO drops!
        base, port, _ = self._start_desktop_broker(extra_args=["--max-ws-lifetime-seconds", "30"])
        alice_hdrs = _alice_headers(port)
        sid = self._create_session(base, port, alice_hdrs, "R4/R5 Multi-Frame 64K")

        ws = SyncWebSocketClient.connect("127.0.0.1", port, f"/desktop/ws/wisp/{sid}?epoch=1", headers=alice_hdrs)
        try:
            mux = _SyncWispClientHelper(ws)
            self.assertEqual(mux.connect_stream(1, "pod", 7682), "open")

            sleep_cat = (
                "import hashlib, sys, time; "
                "time.sleep(1.8); "
                "data = sys.stdin.buffer.read(); "
                "sys.stdout.write(f'{len(data)}:{hashlib.sha256(data).hexdigest()}\\n')"
            )
            exec_dec = ExecFrameDecoder()
            credits = WISP_INITIAL_BUFFER
            mux.send_stream_data(
                1,
                encode_exec_frame(
                    EXEC_START,
                    json.dumps({"argv": [sys.executable, "-c", sleep_cat], "tty": False}).encode("utf-8"),
                ),
            )
            credits -= 1
            # Pack 4 x 16300 B EXEC_STDIN frames into each 65220 B (<= 64 KiB) Wisp DATA packet (96 packets = 384 frames).
            unit = b"M" * 16300
            packed_64k = b"".join(encode_exec_frame(EXEC_STDIN, unit) for _ in range(4))
            self.assertLessEqual(len(packed_64k), 65536)

            sent_pkts = 0
            total_pkts = 96
            while sent_pkts < total_pkts:
                if credits > 0:
                    mux.send_stream_data(1, packed_64k)
                    credits -= 1
                    sent_pkts += 1
                else:
                    # Wait for consumption-based CONTINUE refill on stream 1 and read exact buf_rem (L1)!
                    prev_cnt = mux.continue_counts.get(1, 0)
                    deadline_c = time.monotonic() + 8.0
                    while mux.continue_counts.get(1, 0) == prev_cnt and time.monotonic() < deadline_c:
                        mux._pump_once(timeout=max(0.1, deadline_c - time.monotonic()))
                    self.assertGreater(mux.continue_counts.get(1, 0), prev_cnt, "expected CONTINUE refill after sleep")
                    credits = mux.last_continue_window.get(1, 0)
                    self.assertGreater(credits, 0)

            while credits <= 0:
                prev_cnt = mux.continue_counts.get(1, 0)
                mux._pump_once(timeout=5.0)
                if mux.continue_counts.get(1, 0) > prev_cnt:
                    credits = mux.last_continue_window.get(1, 0)
            mux.send_stream_data(1, encode_exec_frame(EXEC_STDIN_EOF, b""))

            expected_len = total_pkts * 4 * len(unit)
            expected_sha = hashlib.sha256(unit * (total_pkts * 4)).hexdigest()
            out_buf = bytearray()
            got_rc: int | None = None
            while got_rc is None:
                for mt, pl in mux.recv_exec_frames(1, exec_dec, timeout=10.0):
                    if mt == EXEC_STDOUT:
                        out_buf.extend(pl)
                    elif mt == EXEC_EXIT:
                        (got_rc,) = struct.unpack("!i", pl)
            self.assertEqual(got_rc, 0)
            self.assertGreaterEqual(mux.continue_counts.get(1, 0), 2)
            self.assertEqual(out_buf.decode("utf-8").strip(), f"{expected_len}:{expected_sha}")

            # R5-M1 / R6-M1 negative control (non-vacuous!): TWO valid 40 KiB exec frames concatenated (~80 KiB > 64 KiB)
            # would decode cleanly in ExecFrameDecoder, so ONLY the 64 KiB packet cap rejects it with WISP_CLOSE_INVALID_INFO!
            oversize_valid_exec = encode_exec_frame(EXEC_STDIN, b"x" * 40000) * 2
            self.assertGreater(len(oversize_valid_exec), 65536)
            self.assertEqual(mux.connect_stream(2, "pod", 7682), "open")
            mux.send_stream_data(2, oversize_valid_exec)
            deadline_ov = time.monotonic() + 5.0
            while 2 not in mux.stream_closed and time.monotonic() < deadline_ov:
                mux._pump_once(timeout=max(0.1, deadline_ov - time.monotonic()))
            self.assertEqual(mux.stream_closed.get(2), WISP_CLOSE_INVALID_INFO)
        finally:
            ws.close()

        # 2. R4-M2 + R5-M1 + R6-M1: `nexus-exec --agent-ws` uploading 5.5 MiB directly to SessionAgentServer `/exec`
        #    while child sleeps 1.8 s, PLUS non-vacuous ~80 KiB valid exec frames refused with 1009, PLUS
        #    _AgentWsWispStream exec (0x41 refused) vs 9p (80 KiB admitted) parity proof!
        async def _agent_ws_bulk() -> None:
            from desktop.wisp_mux import _AgentWsWispStream

            oversize_valid_exec = encode_exec_frame(EXEC_STDIN, b"x" * 40000) * 2
            secret = secrets.token_hex(32)
            work_ag = self.tmp_dir / "work-r4-agent-ws"
            work_ag.mkdir(parents=True, exist_ok=True)
            agent = SessionAgentServer(
                host="127.0.0.1",
                port=0,
                secret=secret,
                work_dir=work_ag,
                backend_mode="local-pty",
            )
            await agent.start()
            try:
                owner_hash = compute_owner_sub_hash("alice-sub-001")
                ag_sid = "tui-r4agws01"
                ts_str = str(int(time.time()))
                nonce = secrets.token_hex(16)
                sig = compute_agent_signature(secret, ts_str, nonce, ag_sid, owner_hash, channel="exec")

                bulk_data = (b"fedcba9876543210" * 1024) * 352  # 5.5 MiB
                bulk_sha = hashlib.sha256(bulk_data).hexdigest()

                def _run_agent_cli() -> subprocess.CompletedProcess[bytes]:
                    return subprocess.run(
                        [
                            sys.executable,
                            str(DESKTOP_DIR / "nexus-exec"),
                            "--agent-ws",
                            f"ws://127.0.0.1:{agent.bound_port}/exec",
                            "--header",
                            f"X-Nexus-Agent-Timestamp:{ts_str}",
                            "--header",
                            f"X-Nexus-Agent-Nonce:{nonce}",
                            "--header",
                            f"X-Nexus-Agent-Signature:{sig}",
                            "--header",
                            f"X-Nexus-Session-Id:{ag_sid}",
                            "--header",
                            f"X-Nexus-Owner-Hash:{owner_hash}",
                            "--stdio",
                            "--",
                            sys.executable,
                            "-c",
                            sleep_cat,
                        ],
                        input=bulk_data,
                        capture_output=True,
                        timeout=25.0,
                    )

                res = await asyncio.to_thread(_run_agent_cli)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"R4-M2 --agent-ws bulk upload with >1.5s sleep failed: rc={res.returncode}, stderr={res.stderr!r}",
                )
                self.assertEqual(res.stdout.decode("utf-8").strip(), f"{len(bulk_data)}:{bulk_sha}")

                # R5-M1 / R6-M1 negative control (non-vacuous!): valid 2x40 KiB exec frames (~80 KiB) -> 1009!
                ts2 = str(int(time.time()))
                nonce2 = secrets.token_hex(16)
                sig2 = compute_agent_signature(secret, ts2, nonce2, ag_sid, owner_hash, channel="exec")

                def _send_oversize_agent_msg() -> int | None:
                    ws_ov = SyncWebSocketClient.connect(
                        "127.0.0.1",
                        agent.bound_port,
                        "/exec",
                        headers={
                            "X-Nexus-Agent-Timestamp": ts2,
                            "X-Nexus-Agent-Nonce": nonce2,
                            "X-Nexus-Agent-Signature": sig2,
                            "X-Nexus-Session-Id": ag_sid,
                            "X-Nexus-Owner-Hash": owner_hash,
                        },
                    )
                    try:
                        ws_ov.send_binary(oversize_valid_exec)
                        while True:
                            ws_ov.recv(timeout=3.0)
                    except WebSocketClosed as exc:
                        return exc.code
                    finally:
                        ws_ov.close()

                ov_code = await asyncio.to_thread(_send_oversize_agent_msg)
                self.assertEqual(ov_code, 1009, "R5-M1: ~80 KiB valid concatenated exec frames must close with 1009")

                # R6-M1: Verify _AgentWsWispStream(channel="exec") rejects ~80 KiB with 0x41 while channel="9p" permits 80 KiB!
                class _CapAgentWS:
                    def __init__(self) -> None:
                        self.closed = False
                        self.sent: list[bytes] = []

                    async def recv(self) -> Any:
                        await asyncio.sleep(30.0)
                        raise WebSocketClosed(1000, "")

                    async def send_binary(self, data: bytes) -> None:
                        self.sent.append(data)

                    async def close(self, code: int = 1000, reason: str = "") -> None:
                        del code, reason
                        self.closed = True

                closed_reasons: dict[int, int] = {}

                async def _noop_data(_sid: int, _data: bytes) -> bool:
                    return True

                async def _rec_close(stream_id: int, reason: int) -> None:
                    closed_reasons[stream_id] = reason

                ws_exec_mock = _CapAgentWS()
                st_exec = _AgentWsWispStream(
                    11,
                    ws_exec_mock,  # type: ignore[arg-type]
                    _noop_data,
                    _rec_close,
                    channel="exec",
                )
                await st_exec.write(oversize_valid_exec)
                self.assertEqual(closed_reasons.get(11), WISP_CLOSE_INVALID_INFO)
                self.assertTrue(ws_exec_mock.closed)
                self.assertEqual(ws_exec_mock.sent, [])

                ws_9p_mock = _CapAgentWS()
                st_9p = _AgentWsWispStream(
                    12,
                    ws_9p_mock,  # type: ignore[arg-type]
                    _noop_data,
                    _rec_close,
                    channel="9p",
                )
                try:
                    p9_80k = b"P" * 80000
                    await st_9p.write(p9_80k)
                    self.assertNotIn(12, closed_reasons)
                    self.assertFalse(ws_9p_mock.closed)
                    self.assertEqual(ws_9p_mock.sent, [p9_80k])
                finally:
                    await st_9p.close()
            finally:
                await agent.shutdown()

        asyncio.run(_agent_ws_bulk())


class LiveUnkernelBundleRuntimeTests(unittest.TestCase):
    """Verifies live same-origin Unkernel bundle serving, split CSP, RFC 9110 Range,
    non-root 9p2000.L UID/GID projection, desktop.js manifest/Wisp bridge parity,
    and build-unkernel-bundle.sh + unkernel-nexus.patch security guards.
    """

    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="nexus-unkernel-live-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_static_csp_split_range_head_etag_and_security_headers(self) -> None:
        bundle_dir = self.tmp_dir / "bundle"
        (bundle_dir / "unkernel" / "distros").mkdir(parents=True)
        (bundle_dir / "unkernel" / "assets").mkdir(parents=True)

        erofs_bytes = bytes((i * 37) & 0xFF for i in range(180_000))
        (bundle_dir / "unkernel" / "distros" / "alpine-test.erofs").write_bytes(erofs_bytes)
        (bundle_dir / "unkernel" / "assets" / "unkernel.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
        (bundle_dir / "unkernel" / "index.html").write_text(
            "<!doctype html><html><head><title>Unkernel</title></head><body>ok</body></html>\n",
            encoding="utf-8",
        )
        (bundle_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "runtime": "unkernel",
                    "version": "test",
                    "origin_policy": "same-origin-only",
                    "entry": "unkernel/index.html",
                    "default_distro": "alpine",
                    "assets": ["unkernel/index.html", "unkernel/distros/alpine-test.erofs"],
                }
            ),
            encoding="utf-8",
        )
        # Plant a symlink escape inside bundle_dir that MUST fail closed with 404.
        outside_secret = self.tmp_dir / "outside-secret.txt"
        outside_secret.write_text("top-secret\n", encoding="utf-8")
        (bundle_dir / "escape.txt").symlink_to(outside_secret)

        state_dir = self.tmp_dir / "state"
        proc, ready = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--state-dir",
                str(state_dir),
                "--desktop-enabled",
                "--desktop-static-dir",
                str(bundle_dir),
            ]
        )
        try:
            port = int(ready["port"])
            base = f"http://127.0.0.1:{port}"
            alice = _alice_headers(port)

            # 1. Top-level /desktop/ keeps X-Frame-Options: DENY and strict DESKTOP_CSP (zero unsafe-inline).
            st_root, hdr_root, _ = _http_req(f"{base}/desktop/", headers=alice)
            self.assertEqual(st_root, 200)
            self.assertEqual(hdr_root.get("x-frame-options"), "DENY")
            self.assertEqual(hdr_root.get("content-security-policy"), DESKTOP_CSP)
            self.assertIn("frame-ancestors 'none'", hdr_root.get("content-security-policy", ""))
            self.assertNotIn("unsafe-inline", hdr_root.get("content-security-policy", ""))
            self.assertEqual(hdr_root.get("cross-origin-opener-policy"), "same-origin")
            self.assertEqual(hdr_root.get("cross-origin-embedder-policy"), "require-corp")
            self.assertEqual(hdr_root.get("cross-origin-resource-policy"), "same-origin")

            # 2. /desktop/static/unkernel/index.html uses X-Frame-Options: SAMEORIGIN + DESKTOP_STATIC_CSP
            #    while keeping script-src strictly locked (no unsafe-inline / unsafe-eval) and connect-src 'self'.
            st_doc, hdr_doc, body_doc = _http_req(f"{base}/desktop/static/unkernel/index.html", headers=alice)
            self.assertEqual(st_doc, 200)
            self.assertIn(b"Unkernel", body_doc)
            self.assertEqual(hdr_doc.get("x-frame-options"), "SAMEORIGIN")
            csp_static = hdr_doc.get("content-security-policy", "")
            self.assertEqual(csp_static, DESKTOP_STATIC_CSP)
            self.assertIn("frame-ancestors 'self'", csp_static)
            self.assertIn("manifest-src 'self'", csp_static)
            self.assertIn("script-src 'self' 'wasm-unsafe-eval'", csp_static)
            self.assertIn("connect-src 'self'", csp_static)
            self.assertNotIn("'unsafe-eval'", csp_static)
            self.assertEqual(hdr_doc.get("cross-origin-opener-policy"), "same-origin")
            self.assertEqual(hdr_doc.get("cross-origin-embedder-policy"), "require-corp")
            self.assertEqual(hdr_doc.get("cross-origin-resource-policy"), "same-origin")

            # 3. HEAD on .erofs returns 200 with Content-Length, ETag, Accept-Ranges, empty body (and ignores Range).
            erofs_url = f"{base}/desktop/static/unkernel/distros/alpine-test.erofs"
            st_head, hdr_head, body_head = _http_req(
                erofs_url,
                method="HEAD",
                headers={**alice, "Range": "bytes=0-100"},
            )
            self.assertEqual(st_head, 200)
            self.assertEqual(body_head, b"")
            self.assertEqual(hdr_head.get("content-length"), str(len(erofs_bytes)))
            self.assertEqual(hdr_head.get("accept-ranges"), "bytes")
            self.assertEqual(hdr_head.get("content-type"), "application/octet-stream")
            etag = hdr_head.get("etag", "")
            self.assertTrue(etag.startswith('"') and etag.endswith('"'), etag)

            # 4. HEAD and GET on missing static asset BOTH return 404 with aligned SAMEORIGIN + DESKTOP_STATIC_CSP (R1-L3).
            st_miss_head, hdr_miss_head, body_miss_head = _http_req(
                f"{base}/desktop/static/does-not-exist.erofs",
                method="HEAD",
                headers=alice,
            )
            self.assertEqual(st_miss_head, 404)
            self.assertEqual(body_miss_head, b"")
            self.assertEqual(hdr_miss_head.get("x-frame-options"), "SAMEORIGIN")
            self.assertEqual(hdr_miss_head.get("content-security-policy"), DESKTOP_STATIC_CSP)

            st_miss_get, hdr_miss_get, _ = _http_req(
                f"{base}/desktop/static/does-not-exist.erofs",
                method="GET",
                headers=alice,
            )
            self.assertEqual(st_miss_get, 404)
            self.assertEqual(hdr_miss_get.get("x-frame-options"), "SAMEORIGIN")
            self.assertEqual(hdr_miss_get.get("content-security-policy"), DESKTOP_STATIC_CSP)

            # 5. Single byte-Range (start-end, suffix, open-ended) returns 206 Partial Content with exact slices.
            st_r1, hdr_r1, body_r1 = _http_req(erofs_url, headers={**alice, "Range": "bytes=0-65535"})
            self.assertEqual(st_r1, 206)
            self.assertEqual(hdr_r1.get("content-range"), f"bytes 0-65535/{len(erofs_bytes)}")
            self.assertEqual(body_r1, erofs_bytes[:65536])

            st_r2, hdr_r2, body_r2 = _http_req(erofs_url, headers={**alice, "Range": "bytes=-1024"})
            self.assertEqual(st_r2, 206)
            self.assertEqual(hdr_r2.get("content-range"), f"bytes {len(erofs_bytes) - 1024}-{len(erofs_bytes) - 1}/{len(erofs_bytes)}")
            self.assertEqual(body_r2, erofs_bytes[-1024:])

            st_r3, hdr_r3, body_r3 = _http_req(erofs_url, headers={**alice, "Range": "bytes=170000-"})
            self.assertEqual(st_r3, 206)
            self.assertEqual(hdr_r3.get("content-range"), f"bytes 170000-{len(erofs_bytes) - 1}/{len(erofs_bytes)}")
            self.assertEqual(body_r3, erofs_bytes[170000:])

            # 6. Out-of-bounds / invalid Range AND >4300-digit DoS Range headers return clean RFC 9110 responses (R1-M5).
            st_416, hdr_416, body_416 = _http_req(erofs_url, headers={**alice, "Range": "bytes=9999999-"})
            self.assertEqual(st_416, 416)
            self.assertEqual(hdr_416.get("content-range"), f"bytes */{len(erofs_bytes)}")
            self.assertEqual(body_416, b"")

            huge_nines = "9" * 5000
            st_huge_start, _, _ = _http_req(erofs_url, headers={**alice, "Range": f"bytes={huge_nines}-"})
            self.assertEqual(st_huge_start, 416)
            st_huge_end, hdr_huge_end, body_huge_end = _http_req(
                erofs_url, headers={**alice, "Range": f"bytes=0-{huge_nines}"}
            )
            self.assertEqual(st_huge_end, 206)
            self.assertEqual(hdr_huge_end.get("content-range"), f"bytes 0-{len(erofs_bytes) - 1}/{len(erofs_bytes)}")
            self.assertEqual(len(body_huge_end), len(erofs_bytes))
            st_huge_sfx, _, body_huge_sfx = _http_req(erofs_url, headers={**alice, "Range": f"bytes=-{huge_nines}"})
            self.assertEqual(st_huge_sfx, 206)
            self.assertEqual(len(body_huge_sfx), len(erofs_bytes))
            st_huge_zero, _, _ = _http_req(erofs_url, headers={**alice, "Range": f"bytes=-{'0' * 5000}"})
            self.assertEqual(st_huge_zero, 416)

            # 7. If-None-Match returns 304 Not Modified; matching If-Range returns 206; stale If-Range returns 200.
            st_304, _, body_304 = _http_req(erofs_url, headers={**alice, "If-None-Match": etag})
            self.assertEqual(st_304, 304)
            self.assertEqual(body_304, b"")

            st_ir_ok, _, body_ir_ok = _http_req(
                erofs_url,
                headers={**alice, "Range": "bytes=10-19", "If-Range": etag},
            )
            self.assertEqual(st_ir_ok, 206)
            self.assertEqual(body_ir_ok, erofs_bytes[10:20])

            st_ir_stale, _, body_ir_stale = _http_req(
                erofs_url,
                headers={**alice, "Range": "bytes=10-19", "If-Range": '"stale-etag"'},
            )
            self.assertEqual(st_ir_stale, 200)
            self.assertEqual(len(body_ir_stale), len(erofs_bytes))

            # 8. Symlink escape and path traversal under /desktop/static/ fail closed (404).
            st_sym, _, _ = _http_req(f"{base}/desktop/static/escape.txt", headers=alice)
            self.assertEqual(st_sym, 404)
            st_trav, _, _ = _http_req(f"{base}/desktop/static/..%2foutside-secret.txt", headers=alice)
            self.assertEqual(st_trav, 404)
        finally:
            _stop_proc(proc)

    def test_ninep_nonroot_uname_projection_refuses_root_zero(self) -> None:
        work = self.tmp_dir / "work-9p"
        work.mkdir(parents=True)
        (work / "sample.txt").write_text("ok\n", encoding="utf-8")

        def _attach_and_getattr(uname: str, n_uname: int) -> tuple[int, int]:
            srv = NineP2000LServer(work)
            try:
                tattach = _pack_p9_msg(
                    P9_TATTACH,
                    1,
                    struct.pack("<II", 1, P9_NOFID)
                    + _pack_p9_str(uname)
                    + _pack_p9_str("/work")
                    + struct.pack("<I", n_uname),
                )
                rattach = srv.handle_packet(tattach)
                self.assertEqual(rattach[4], P9_RATTACH)

                tgetattr = _pack_p9_msg(P9_TGETATTR, 2, struct.pack("<IQ", 1, 0x07FF))
                rgetattr = srv.handle_packet(tgetattr)
                self.assertEqual(rgetattr[4], P9_RGETATTR)
                # Rgetattr layout after 7-byte header: valid(8) + qid(13) + mode(4) + uid(4) + gid(4)
                uid, gid = struct.unpack_from("<II", rgetattr, 7 + 8 + 13 + 4)
                return uid, gid
            finally:
                srv.close()

        # Default attach and Linux P9_NONUNAME with non-numeric uname keep 65532:65532.
        self.assertEqual(_attach_and_getattr("nonroot", 65532), (65532, 65532))
        self.assertEqual(_attach_and_getattr("nobody", 0xFFFFFFFF), (65532, 65532))

        # Non-root guest uname="<uid>:<gid>" (as sent by Alpine mount-work.sh) projects cleanly.
        self.assertEqual(_attach_and_getattr("1000:1000", 0xFFFFFFFF), (1000, 1000))
        self.assertEqual(_attach_and_getattr("1000:2000", 0xFFFFFFFF), (1000, 2000))
        self.assertEqual(_attach_and_getattr("1000:2000", 1000), (1000, 2000))
        self.assertEqual(_attach_and_getattr("nobody", 1000), (1000, 1000))

        # Security boundary: root (0), negative, overflow, or malformed unames MUST NEVER project UID/GID 0!
        for bad_uname, bad_n in [
            ("0:0", 0xFFFFFFFF),
            ("0:1000", 0xFFFFFFFF),
            ("1000:0", 0xFFFFFFFF),
            ("root", 0),
            ("nobody", 0),
            ("-1:1000", 0xFFFFFFFF),
            ("4294967294:4294967294", 0xFFFFFFFF),
            ("4294967295:4294967295", 0xFFFFFFFF),
            ("0:0", 0),
        ]:
            uid, gid = _attach_and_getattr(bad_uname, bad_n)
            self.assertEqual((uid, gid), (65532, 65532), f"failed for uname={bad_uname!r}, n_uname={bad_n}")

        # R1-L4: Per-fid UID/GID isolation across simultaneous multi-attach + Twalk on one server instance.
        srv = NineP2000LServer(work)
        try:
            for fid, uname, n_uname in [(1, "1000:1000", 0xFFFFFFFF), (2, "nonroot", 65532)]:
                tattach = _pack_p9_msg(
                    P9_TATTACH,
                    fid,
                    struct.pack("<II", fid, P9_NOFID)
                    + _pack_p9_str(uname)
                    + _pack_p9_str("/work")
                    + struct.pack("<I", n_uname),
                )
                self.assertEqual(srv.handle_packet(tattach)[4], P9_RATTACH)
            for src_fid, dst_fid in [(1, 11), (2, 12)]:
                twalk = _pack_p9_msg(
                    P9_TWALK,
                    dst_fid,
                    struct.pack("<IIH", src_fid, dst_fid, 1) + _pack_p9_str("sample.txt"),
                )
                self.assertEqual(srv.handle_packet(twalk)[4], P9_RWALK)

            def _getattr_fid(fid: int) -> tuple[int, int]:
                r = srv.handle_packet(_pack_p9_msg(P9_TGETATTR, 100 + fid, struct.pack("<IQ", fid, 0x07FF)))
                self.assertEqual(r[4], P9_RGETATTR)
                return struct.unpack_from("<II", r, 7 + 8 + 13 + 4)

            self.assertEqual(_getattr_fid(1), (1000, 1000))
            self.assertEqual(_getattr_fid(11), (1000, 1000))
            self.assertEqual(_getattr_fid(2), (65532, 65532))
            self.assertEqual(_getattr_fid(12), (65532, 65532))

            # R2-L1: In-place Twalk (newfid == fid) MUST clunk any open FD on the prior fid rather than leaking it!
            leaked_fd = os.open(work / "sample.txt", os.O_RDONLY)
            srv._fids[11].fd = leaked_fd
            twalk_inplace = _pack_p9_msg(P9_TWALK, 150, struct.pack("<IIH", 11, 11, 0))
            self.assertEqual(srv.handle_packet(twalk_inplace)[4], P9_RWALK)
            with self.assertRaises(OSError):
                os.fstat(leaked_fd)
            self.assertEqual(_getattr_fid(11), (1000, 1000))
        finally:
            srv.close()

    def test_desktop_js_manifest_entry_validation_and_wisp_bridge_parity(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary not available in PATH")

        desktop_js = DESKTOP_DIR / "ui" / "desktop.js"
        # Syntax check first.
        chk = subprocess.run([node_bin, "--check", str(desktop_js)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # Execute the real desktop.js inside a minimal Node vm harness and assert validateManifestEntry,
        # buildUnkernelIframeUrl, and NexusWispBridge dual-MessagePort stream-ID parity isolation!
        harness_js = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const src = fs.readFileSync(process.argv[1], "utf8");
const msgListeners = [];
const wsInstances = [];
class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  constructor(url) {
    this.url = url;
    this.readyState = MockWebSocket.CONNECTING;
    this.listeners = {};
    this.closedWith = null;
    this.sent = [];
    wsInstances.push(this);
  }
  addEventListener(ev, fn) {
    (this.listeners[ev] = this.listeners[ev] || []).push(fn);
  }
  emit(ev, payload) {
    for (const fn of this.listeners[ev] || []) fn(payload);
  }
  send(data) { this.sent.push(data); }
  close(code, reason) {
    this.closedWith = { code, reason };
    this.readyState = MockWebSocket.CLOSED;
  }
}
const createdChannels = [];
class MockMessageChannel {
  constructor() {
    this.closedCount = 0;
    const mk = () => ({
      onmessage: null,
      posted: [],
      closed: false,
      postMessage(msg) { this.posted.push(msg); },
      close() { this.closed = true; },
    });
    this.port1 = mk();
    this.port2 = mk();
    createdChannels.push(this);
  }
}
const sandbox = {
  console,
  Uint8Array,
  DataView,
  ArrayBuffer,
  URLSearchParams,
  WebSocket: MockWebSocket,
  MessageChannel: MockMessageChannel,
  CustomEvent: class CustomEvent { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  setTimeout,
  clearTimeout,
  document: {
    body: { dataset: { desktopPath: "/desktop", terminalPath: "/terminal", handoverAt: "780" } },
    querySelector: () => null,
    getElementById: () => null,
  },
  window: {
    location: { protocol: "https:", host: "stream.example.invalid", origin: "https://stream.example.invalid" },
    addEventListener(ev, fn) { if (ev === "message") msgListeners.push(fn); },
    dispatchEvent() {},
  },
  self: { crossOriginIsolated: true },
  WebAssembly: { Suspending: function () {} },
};
sandbox.globalThis = sandbox;
vm.runInNewContext(src, sandbox, { filename: "desktop.js" });

const {
  validateManifestEntry,
  buildUnkernelIframeUrl,
  WispHandoverClient,
  NexusWispBridge,
} = sandbox.window.__nexusDesktopHelpers;

// 1. validateManifestEntry allowlist vs fail-closed rejections.
assert.equal(validateManifestEntry("unkernel/index.html"), "unkernel/index.html");
assert.equal(validateManifestEntry("boot.html"), "boot.html");
for (const bad of [
  null, undefined, "", 123,
  "../escape.html", "unkernel/../escape.html", "./index.html", "a/./b.html",
  "/abs/index.html", "https://evil.example/index.html", "javascript:alert(1)",
  "unkernel/index.js", "unkernel/index.html?x=1", "unkernel\\index.html",
]) {
  assert.equal(validateManifestEntry(bad), null, `expected rejection for ${String(bad)}`);
}

// 2. buildUnkernelIframeUrl enforces same-origin relative path & RAM-only flags.
const ramUrl = buildUnkernelIframeUrl("unkernel/index.html", { default_distro: "alpine" }, { ramOnly: true });
assert.ok(ramUrl.startsWith("/desktop/static/unkernel/index.html?"), ramUrl);
assert.ok(ramUrl.includes("ramonly=1"), ramUrl);
assert.ok(ramUrl.includes("routes=0"), ramUrl);
const cacheUrl = buildUnkernelIframeUrl("unkernel/index.html", { default_distro: "alpine" }, { ramOnly: false, indexedDbDisabled: false });
assert.ok(!cacheUrl.includes("ramonly=1"), cacheUrl);
assert.ok(!cacheUrl.includes("data=0"), cacheUrl);
// R2-L5: When persistence.indexedDb is false (even in browser-cache mode), disable IndexedDB data/autosuspend!
const noIdbUrl = buildUnkernelIframeUrl("unkernel/index.html", { default_distro: "alpine" }, { ramOnly: false, indexedDbDisabled: true });
assert.ok(noIdbUrl.includes("data=0") && noIdbUrl.includes("autosuspend=0"), noIdbUrl);
assert.ok(!noIdbUrl.includes("ramonly=1"), noIdbUrl);

// 3. NexusWispBridge enforces strict odd (guest) / even (host) stream-ID parity isolation!
const sentToMux = [];
const fakeClient = {
  sendBinary(raw) { sentToMux.push(new Uint8Array(raw)); },
};
const bridge = new NexusWispBridge(fakeClient, { sessionId: "tui-test", ramOnly: true });
const guestPosted = [];
const hostPosted = [];
const mkPort = (bag) => ({
  onmessage: null,
  postMessage(msg) { bag.push(msg); },
  close() {},
});
bridge.guestPort = mkPort(guestPosted);
bridge.hostPort = mkPort(hostPosted);
bridge._bindPort(bridge.guestPort, 1, bridge.guestStreams);
bridge._bindPort(bridge.hostPort, 0, bridge.hostStreams);

const mkPkt = (type, sid, extra = [0xaa]) => {
  const b = new Uint8Array(5 + extra.length);
  b[0] = type;
  new DataView(b.buffer).setUint32(1, sid >>> 0, true);
  b.set(extra, 5);
  return b;
};

// Guest port accepts odd stream 1, drops even stream 2 and control stream 0.
bridge.guestPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 1) } });
bridge.guestPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 2) } });
bridge.guestPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x02, 0) } });
// Host port accepts even stream 2, drops odd stream 3 and control stream 0.
bridge.hostPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 2) } });
bridge.hostPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 3) } });
bridge.hostPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x02, 0) } });

assert.equal(sentToMux.length, 2, "only parity-valid stream packets may reach WispHandoverClient");
assert.equal(new DataView(sentToMux[0].buffer).getUint32(1, true), 1);
assert.equal(new DataView(sentToMux[1].buffer).getUint32(1, true), 2);

// Inbound routing: odd -> guestPort only; even -> hostPort only; stream 0 CONTINUE -> wisp:hello on both!
bridge.handleServerBinary(mkPkt(0x03, 0, [64, 0, 0, 0]));
bridge.handleServerBinary(mkPkt(0x02, 1, [0x11]));
bridge.handleServerBinary(mkPkt(0x02, 2, [0x22]));

assert.equal(JSON.stringify(guestPosted.filter((m) => m.type === "wisp:hello")), JSON.stringify([{ type: "wisp:hello", credit: 64 }]));
assert.equal(JSON.stringify(hostPosted.filter((m) => m.type === "wisp:hello")), JSON.stringify([{ type: "wisp:hello", credit: 64 }]));
const guestRxSids = guestPosted.filter((m) => m.type === "wisp:rx").map((m) => new DataView(m.packet.buffer, m.packet.byteOffset, m.packet.byteLength).getUint32(1, true));
const hostRxSids = hostPosted.filter((m) => m.type === "wisp:rx").map((m) => new DataView(m.packet.buffer, m.packet.byteOffset, m.packet.byteLength).getUint32(1, true));
assert.deepEqual(guestRxSids, [1]);
assert.deepEqual(hostRxSids, [2]);

// Reset clears active stream sets and notifies both ports.
bridge.handleServerReset("reconnect");
assert.equal(guestPosted.some((m) => m.type === "wisp:reset"), true);
assert.equal(hostPosted.some((m) => m.type === "wisp:reset"), true);

// 4. R1-M1 + R1-L2: Duplicate nexus:iframe-ready with same bootId MUST NOT tear down live ports;
//    genuine reload with new bootId MUST tear down old ports and advance firstGuestId/firstHostId monotonically!
const iframePosted = [];
const fakeContentWin = {
  postMessage(msg) { iframePosted.push(msg); },
};
const bridge2 = new NexusWispBridge(fakeClient, { sessionId: "tui-boot", ramOnly: true });
bridge2.attachIframe({ contentWindow: fakeContentWin });
const onWinMsg = msgListeners[msgListeners.length - 1];
onWinMsg({ origin: "https://stream.example.invalid", source: fakeContentWin, data: { type: "nexus:iframe-ready", bootId: "boot-a" } });
assert.equal(iframePosted.length, 1);
assert.equal(iframePosted[0].bootId, "boot-a");
assert.equal(iframePosted[0].firstGuestId, 1);
assert.equal(iframePosted[0].firstHostId, 2);
const origGuestPort = bridge2.guestPort;
const origHostPort = bridge2.hostPort;
// Duplicate 250ms retry ping with same bootId keeps ports alive!
onWinMsg({ origin: "https://stream.example.invalid", source: fakeContentWin, data: { type: "nexus:iframe-ready", bootId: "boot-a" } });
assert.equal(iframePosted.length, 1, "duplicate bootId must not re-issue ports");
assert.equal(origGuestPort.closed, false, "duplicate bootId must not close live guestPort");
assert.equal(origHostPort.closed, false, "duplicate bootId must not close live hostPort");
// Send traffic on sid=5 (guest) and sid=6 (host), then reload with boot-b -> monotonic IDs 7 & 8!
bridge2.guestPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 5) } });
bridge2.hostPort.onmessage({ data: { type: "wisp:tx", packet: mkPkt(0x01, 6) } });
onWinMsg({ origin: "https://stream.example.invalid", source: fakeContentWin, data: { type: "nexus:iframe-ready", bootId: "boot-b" } });
assert.equal(origGuestPort.closed, true, "genuine reload must tear down prior guestPort");
assert.equal(origHostPort.closed, true, "genuine reload must tear down prior hostPort");
assert.equal(iframePosted.length, 2);
assert.equal(iframePosted[1].bootId, "boot-b");
assert.equal(iframePosted[1].firstGuestId, 7);
assert.equal(iframePosted[1].firstHostId, 8);

// 5. R1-M2 + R1-L1: Superseded CONNECTING socket is closed immediately, cannot corrupt healthy connId/auth,
//    and primary close(4000) outside active swap triggers reset + reconnect!
const resets = [];
const wc = new WispHandoverClient("tui-r1m2");
wc.onWispReset = (r) => resets.push(r);
wc.connectInitial();
const sock1 = wsInstances[wsInstances.length - 1];
assert.equal(wc.connectingWs, sock1);
// Second connectInitial while sock1 is still CONNECTING supersedes & closes sock1.
wc.connectInitial();
const sock2 = wsInstances[wsInstances.length - 1];
assert.equal(sock1.closedWith && sock1.closedWith.code, 1000);
assert.equal(wc.connectingWs, sock2);
// Late open/message on sock1 MUST be ignored and cannot poison sock2!
sock1.readyState = MockWebSocket.OPEN;
sock1.emit("open");
assert.equal(wc.ws, null);
sock2.readyState = MockWebSocket.OPEN;
sock2.emit("open");
assert.equal(wc.ws, sock2);
sock2.emit("message", { data: JSON.stringify({ type: "wisp_ready", conn_id: "wconn-good", epoch: 2, handover_at_seconds: 780 }) });
assert.equal(wc.connId, "wconn-good");
sock1.emit("message", { data: JSON.stringify({ type: "wisp_ready", conn_id: "wconn-stale", epoch: 1 }) });
sock1.emit("message", { data: JSON.stringify({ type: "auth_expired", reason: "stale socket" }) });
assert.equal(wc.connId, "wconn-good", "stale socket must not overwrite connId");
assert.equal(wc.retired, false, "stale socket must not retire healthy session");
// R1-L1: Active primary closes with 4000 outside waitingServerFence and with no pendingHandoverWs -> reset + reconnect timer!
sock2.emit("close", { code: 4000, wasClean: true });
assert.equal(wc.ws, null);
assert.ok(resets.includes("handover lost"), `expected handover lost reset, got ${JSON.stringify(resets)}`);
assert.ok(wc.reconnectTimer !== null, "expected Layer-2 reconnect timer on lost 4000 swap");
wc.clearTimers();

// 6. R2-M1: Cross-socket TCP jitter ordering: fence -> close(4000) on oldWs BEFORE handover_ack on newWs
//    MUST complete cleanly onto ws2 with ZERO reset and ZERO reconnectTimer!
const hoResets = [];
const wc2 = new WispHandoverClient("tui-r2m1");
wc2.onWispReset = (r) => hoResets.push(r);
wc2.connectInitial();
const oldWs = wsInstances[wsInstances.length - 1];
oldWs.readyState = MockWebSocket.OPEN;
oldWs.emit("open");
oldWs.emit("message", { data: JSON.stringify({ type: "wisp_ready", conn_id: "wconn-old", epoch: 1, handover_at_seconds: 780 }) });
// Start pending handover socket manually (matching performPreExpiryHandover after auth ping)
const newWs = new MockWebSocket("wss://stream.example.invalid/desktop/ws/wisp/tui-r2m1?epoch=2&handover=wconn-old");
wc2.handingOver = true;
wc2.pendingHandoverWs = newWs;
wc2.attachSocket(newWs, true);
newWs.readyState = MockWebSocket.OPEN;
newWs.emit("open");
newWs.emit("message", { data: JSON.stringify({ type: "wisp_ready", awaiting_handover: true, epoch: 2 }) });
// Server sends handover_server_fence THEN close(4000) on oldWs BEFORE handover_ack arrives on newWs!
oldWs.emit("message", { data: JSON.stringify({ type: "handover_server_fence", epoch: 2 }) });
oldWs.readyState = MockWebSocket.CLOSED;
oldWs.emit("close", { code: 4000, wasClean: true });
assert.equal(hoResets.length, 0, "close(4000) while pendingHandoverWs active must not reset");
assert.equal(wc2.reconnectTimer, null, "close(4000) while pendingHandoverWs active must not schedule reconnect");
// Now handover_ack arrives on newWs -> completes swap seamlessly!
newWs.emit("message", { data: JSON.stringify({ type: "handover_ack", conn_id: "wconn-new", epoch: 2, handover_count: 1 }) });
assert.equal(wc2.ws, newWs, "expected seamless swap onto newWs");
assert.equal(wc2.connId, "wconn-new");
assert.equal(hoResets.length, 0, "zero resets across jittered handover");
assert.equal(wc2.reconnectTimer, null, "zero reconnect timer across jittered handover");
// R2-L2: Once showAuthExpired retires the client, performPreExpiryHandover is a strict no-op.
wc2.showAuthExpired("revoked");
const beforeWsCount = wsInstances.length;
wc2.performPreExpiryHandover();
assert.equal(wsInstances.length, beforeWsCount, "retired client must never open a handover socket");
wc2.clearTimers();

console.log("OK");
"""
        run_res = subprocess.run(
            [node_bin, "-e", harness_js, str(desktop_js)],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        self.assertEqual(run_res.returncode, 0, f"stdout={run_res.stdout}\nstderr={run_res.stderr}")
        self.assertEqual(run_res.stdout.strip(), "OK")

    def test_unkernel_patch_and_bundle_builder_hygiene_and_guards(self) -> None:
        patch_path = DESKTOP_DIR / "unkernel-nexus.patch"
        builder_path = DESKTOP_DIR / "build-unkernel-bundle.sh"
        static_dir = DESKTOP_DIR / "static"

        self.assertTrue(patch_path.is_file(), "unkernel-nexus.patch must exist")
        self.assertTrue(builder_path.is_file(), "build-unkernel-bundle.sh must exist")

        # 1. Git repository MUST remain lightweight: zero .wasm/.erofs/.img binaries under desktop/static/.
        forbidden_exts = {".wasm", ".erofs", ".ext4", ".img"}
        committed_binaries = [
            p for p in static_dir.rglob("*") if p.is_file() and p.suffix.lower() in forbidden_exts
        ]
        self.assertEqual(committed_binaries, [], f"Large VM binaries must not live in git: {committed_binaries}")

        # 2. Stub manifest remains backward-compatible (no `entry` field so existing stub tests stay green).
        stub_manifest = json.loads((static_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("entry", stub_manifest)

        # 3. Patch touches the required hardened Nexus integration files.
        patch_text = patch_path.read_text(encoding="utf-8")
        for expected_file in (
            "js/core/net-wisp.ts",
            "web/src/nexus-bridge.ts",
            "web/src/nexus-exec.ts",
            "web/src/apps/nexus/shell.ts",
            "web/src/apps/nexus/agent.ts",
            "web/vite.config.ts",
            "web/public/early.js",
        ):
            self.assertIn(expected_file, patch_text, f"missing expected patched file: {expected_file}")

        # 4. Builder script passes POSIX sh -n syntax validation and pins exact commit + SHA-256 digests.
        sh_chk = subprocess.run(["sh", "-n", str(builder_path)], capture_output=True, text=True)
        self.assertEqual(sh_chk.returncode, 0, sh_chk.stderr)

        builder_text = builder_path.read_text(encoding="utf-8")
        self.assertRegex(builder_text, r'UNKERNEL_COMMIT="[0-9a-f]{40}"')
        self.assertRegex(builder_text, r'KERNEL_SHA256="[0-9a-f]{64}"')
        self.assertRegex(builder_text, r'DERIVED_UP_WASM_SHA256="[0-9a-f]{64}"')
        self.assertRegex(builder_text, r'DERIVED_SMP_WASM_SHA256="[0-9a-f]{64}"')
        self.assertRegex(builder_text, r'ALPINE_SHA256="[0-9a-f]{64}"')
        self.assertRegex(builder_text, r'DISTROS_JSON_SHA256="[0-9a-f]{64}"')

        # 5. R1-H1: Builder fails closed for unsafe `--out` targets (inside repo, repo ancestor, system/temp/home
        #    roots, symlinks, separate git worktrees, and non-empty non-bundle directories) without deleting data!
        inside_out = REPO_ROOT / "tools" / "terminal-workbench" / "desktop" / "static" / "forbidden-out"
        sentinel_target = self.tmp_dir / "symlink-target"
        sentinel_target.mkdir()
        (sentinel_target / "keep.txt").write_text("do-not-delete\n", encoding="utf-8")
        symlink_out = self.tmp_dir / "out-symlink"
        symlink_out.symlink_to(sentinel_target)

        non_bundle_dir = self.tmp_dir / "existing-non-bundle"
        non_bundle_dir.mkdir()
        (non_bundle_dir / "precious.txt").write_text("keep-me\n", encoding="utf-8")

        other_git_repo = self.tmp_dir / "other-git-repo"
        other_git_repo.mkdir()
        subprocess.run(["git", "-C", str(other_git_repo), "init", "-q"], check=True)
        inside_other_git = other_git_repo / "sub-out"

        for bad_out, expected_err in [
            (inside_out, "git repository"),
            (REPO_ROOT.parent, "git repository"),
            (Path("/"), "system, root, temp-root, or home"),
            (Path("/tmp").resolve(), "system, root, temp-root, or home"),
            (Path("/etc").resolve(), "system, root, temp-root, or home"),
            (Path.home(), "system, root, temp-root, or home"),
            (symlink_out, "symlink"),
            (inside_other_git, "git worktree"),
            (non_bundle_dir, "refusing to overwrite"),
        ]:
            refuse = subprocess.run(
                ["sh", str(builder_path), "--out", str(bad_out)],
                capture_output=True,
                text=True,
                timeout=15.0,
            )
            self.assertNotEqual(refuse.returncode, 0, f"builder must refuse --out {bad_out}")
            self.assertIn(expected_err, refuse.stderr, f"unexpected stderr for {bad_out}: {refuse.stderr}")

        self.assertFalse(inside_out.exists())
        self.assertTrue((sentinel_target / "keep.txt").is_file(), "symlink target must remain intact")
        self.assertTrue((non_bundle_dir / "precious.txt").is_file(), "non-bundle directory must remain intact")

    def test_pod_shell_auto_route_shims_and_clean_desktop_shell_ux(self) -> None:
        import re

        # 1. Extract shell.ts scripts directly from `unkernel-nexus.patch`, syntax-check with `sh -n`,
        #    and execute `setup-route-shims.sh` + `.nexus-route-exec` + `routing-sh` in a real POSIX sh sandbox.
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "node is required to evaluate shell.ts template literals")
        assert node_bin is not None
        patch_text = (DESKTOP_DIR / "unkernel-nexus.patch").read_text(encoding="utf-8")
        m_shell = re.search(
            r"diff --git a/web/src/apps/nexus/shell\.ts b/web/src/apps/nexus/shell\.ts\n"
            r".*?\n@@ [^\n]+ @@\n(.*?)(?=\ndiff --git |\Z)",
            patch_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m_shell, "shell.ts hunk missing from unkernel-nexus.patch")
        assert m_shell is not None
        shell_ts = "\n".join(line[1:] for line in m_shell.group(1).splitlines() if line.startswith("+"))
        extract_js = r"""
const fs = require("fs");
let ts = fs.readFileSync(process.argv[1], "utf8");
ts = ts.replace(/^import .*$/gm, "")
       .replace(/export const /g, "const ")
       .replace(/export default \{[\s\S]*$/m, "")
       .concat("\nmodule.exports = { MOUNT_WORK_SH, SETUP_ROUTE_SHIMS_SH, ROUTING_SH, ENTER_SH, BOOTSTRAP_CONSOLE_SH };\n");
const mod = { exports: {} };
new Function("module", "exports", ts)(mod, mod.exports);
process.stdout.write(JSON.stringify(mod.exports));
"""
        ts_file = self.tmp_dir / "shell.ts"
        ts_file.write_text(shell_ts, encoding="utf-8")
        ext_res = subprocess.run([node_bin, "-e", extract_js, str(ts_file)], capture_output=True, text=True, timeout=15)
        self.assertEqual(ext_res.returncode, 0, ext_res.stderr)
        scripts = json.loads(ext_res.stdout)

        sandbox_home = self.tmp_dir / "guest-home"
        sandbox_home.mkdir()
        app_dir = self.tmp_dir / "app-dir"
        app_dir.mkdir()
        for fname, key in (
            ("mount-work.sh", "MOUNT_WORK_SH"),
            ("setup-route-shims.sh", "SETUP_ROUTE_SHIMS_SH"),
            ("routing-sh", "ROUTING_SH"),
            ("enter.sh", "ENTER_SH"),
            ("bootstrap-console.sh", "BOOTSTRAP_CONSOLE_SH"),
        ):
            p = app_dir / fname
            p.write_text(scripts[key], encoding="utf-8")
            os.chmod(p, 0o755)
            chk = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, f"sh -n failed for {fname}: {chk.stderr}")

        # Mock `nexus-exec` that also returns dynamic pod `/usr/local/bin` discoveries including unsafe names & globs!
        mock_bin = self.tmp_dir / "mock-bin"
        mock_bin.mkdir()
        mock_exec = mock_bin / "nexus-exec"
        mock_exec.write_text(
            "#!/bin/sh\n"
            "for a in \"$@\"; do\n"
            "  case \"$a\" in\n"
            "    *'/usr/local/bin/*'*) printf 'custom-agent-cli\\n*\\n.hidden\\n+pluscmd\\nspace name\\n../escape\\n-badflag\\nsh\\nnexus-exec\\ngit-credential-nexus\\nls\\n'; exit 0 ;;\n"
            "  esac\n"
            "done\n"
            "printf 'POD_ROUTED:'\n"
            "for a in \"$@\"; do printf '[%s]' \"$a\"; done\n"
            "printf '\\n'\n",
            encoding="utf-8",
        )
        os.chmod(mock_exec, 0o755)
        # Provide POSIX `timeout` helper if absent (macOS lacks GNU timeout in /usr/bin).
        if shutil.which("timeout") is None:
            fake_timeout = mock_bin / "timeout"
            fake_timeout.write_text("#!/bin/sh\nshift\nexec \"$@\"\n", encoding="utf-8")
            os.chmod(fake_timeout, 0o755)

        # Pre-seed a stale symlink in `$SHIM_DIR` and a decoy file in cwd to prove stale cleanup & `set -f` no-glob (M4).
        shim_dir = sandbox_home / ".nexus-route-bin"
        shim_dir.mkdir(parents=True, exist_ok=True)
        stale_link = shim_dir / "stale-removed-tool"
        stale_link.symlink_to(".nexus-route-exec")
        glob_cwd = self.tmp_dir / "glob-cwd"
        glob_cwd.mkdir()
        (glob_cwd / "decoy-from-glob").write_text("decoy\n", encoding="utf-8")

        run_env = {
            "HOME": str(sandbox_home),
            "PATH": f"{mock_bin}:/usr/bin:/bin",
            "NEXUS_EXEC_BIN": str(mock_exec),
        }
        setup_res = subprocess.run(
            ["sh", str(app_dir / "setup-route-shims.sh")],
            cwd=str(glob_cwd),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(setup_res.returncode, 0, setup_res.stderr)

        dispatcher = shim_dir / ".nexus-route-exec"
        self.assertTrue(dispatcher.is_file())
        self.assertNotIn("eval ", dispatcher.read_text(encoding="utf-8"))
        self.assertFalse(stale_link.exists() or stale_link.is_symlink(), "stale symlink in $SHIM_DIR must be cleared")
        for expected_shim in ("pi", "codex", "python3", "git", "rg", "make", "cargo", "g++", "custom-agent-cli"):
            self.assertTrue((shim_dir / expected_shim).is_symlink(), f"missing auto-route shim for {expected_shim}")
        for forbidden_shim in (
            "*",
            "decoy-from-glob",
            ".hidden",
            "+pluscmd",
            "space",
            "name",
            "space name",
            "../escape",
            "-badflag",
            "sh",
            "nexus-exec",
            "git-credential-nexus",
            "ls",
        ):
            self.assertFalse(
                (shim_dir / forbidden_shim).exists() or (shim_dir / forbidden_shim).is_symlink(),
                f"forbidden shim created: {forbidden_shim!r}",
            )

        # Verify R2-M1: `tab`/`r` use `local PATH` (never manual `PATH="$_old_path"` that SIGINT skips).
        self.assertNotIn('PATH="$_old_path"', patch_text)
        self.assertIn('local PATH="\\$NEXUS_BASE_PATH"', patch_text)

        # Verify R2-L4: transient discovery failure (empty output) preserves existing dynamic shims.
        fail_exec = mock_bin / "nexus-exec-fail"
        fail_exec.write_text("#!/bin/sh\nexit 124\n", encoding="utf-8")
        os.chmod(fail_exec, 0o755)
        timeout_env = dict(run_env)
        timeout_env["NEXUS_EXEC_BIN"] = str(fail_exec)
        timeout_res = subprocess.run(
            ["sh", str(app_dir / "setup-route-shims.sh")],
            cwd=str(glob_cwd),
            env=timeout_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(timeout_res.returncode, 0, timeout_res.stderr)
        self.assertTrue(
            (shim_dir / "custom-agent-cli").is_symlink(),
            "transient discovery failure must not wipe previously discovered dynamic shims (R2-L4)",
        )

        # Execute bare shims AND explicit `tab`/`pod`/`r` overrides under routing-sh (including special builtins — M4)!
        probe_sh = (
            f'NEXUS_BASE_PATH="$PATH"\n'
            f'PATH="{shim_dir}:$PATH"\n'
            f'export NEXUS_BASE_PATH PATH\n'
            f'. "{app_dir / "routing-sh"}" >/dev/null\n'
            f'printf "BARE_PY=%s\\n" "$(python3 --version)"\n'
            f'printf "BARE_PI=%s\\n" "$(pi --help)"\n'
            f'printf "BARE_CUSTOM=%s\\n" "$(custom-agent-cli --msg "a; b c")"\n'
            f'printf "TAB_PATH=%s\\n" "$(tab sh -c \'printf %s "$PATH"\')"\n'
            f'tab export FOO_TEST=1\n'
            f'printf "AFTER_TAB_EXPORT_FOO=%s\\n" "$FOO_TEST"\n'
            f'printf "AFTER_TAB_EXPORT_PATH=%s\\n" "$PATH"\n'
            f'printf "AFTER_TAB_EXPORT_PY=%s\\n" "$(python3 --version)"\n'
            f'r export BAR_TEST=2\n'
            f'printf "AFTER_R_EXPORT_BAR=%s\\n" "$BAR_TEST"\n'
            f'printf "AFTER_R_EXPORT_PATH=%s\\n" "$PATH"\n'
            f'printf "POD_EXPLICIT=%s\\n" "$(pod uname -a)"\n'
        )
        probe_res = subprocess.run(["sh", "-c", probe_sh], env=run_env, capture_output=True, text=True, timeout=10)
        self.assertEqual(probe_res.returncode, 0, probe_res.stderr)
        kv = dict(line.split("=", 1) for line in probe_res.stdout.splitlines() if "=" in line)
        self.assertEqual(kv["BARE_PY"], "POD_ROUTED:[--cwd][/work][--][python3][--version]")
        self.assertEqual(kv["BARE_PI"], "POD_ROUTED:[--cwd][/work][--][pi][--help]")
        self.assertEqual(kv["BARE_CUSTOM"], "POD_ROUTED:[--cwd][/work][--][custom-agent-cli][--msg][a; b c]")
        self.assertNotIn(str(shim_dir), kv["TAB_PATH"], "tab override must bypass .nexus-route-bin shims")
        self.assertEqual(kv["AFTER_TAB_EXPORT_FOO"], "1")
        self.assertIn(str(shim_dir), kv["AFTER_TAB_EXPORT_PATH"], "tab export must not clobber $PATH shims (M4)")
        self.assertEqual(kv["AFTER_TAB_EXPORT_PY"], "POD_ROUTED:[--cwd][/work][--][python3][--version]")
        self.assertEqual(kv["AFTER_R_EXPORT_BAR"], "2")
        self.assertIn(str(shim_dir), kv["AFTER_R_EXPORT_PATH"], "r export must not clobber $PATH shims (M4)")
        self.assertEqual(kv["POD_EXPLICIT"], "POD_ROUTED:[--cwd][/work][--][uname][-a]")

        # 1b. Verify global Unkernel `Terminal: Console` bootstrap (`BOOTSTRAP_CONSOLE_SH`):
        #     disables online apk fetch, preserves pre-existing /usr/local/bin/curl, installs global
        #     `codex` & `pi` + discovered pod shims, and forwards `--tty` automatically on real PTYs!
        global_bin = self.tmp_dir / "global-usr-local-bin"
        global_lib = self.tmp_dir / "global-usr-local-lib-nexus"
        fake_etc = self.tmp_dir / "global-etc"
        (fake_etc / "profile.d").mkdir(parents=True)
        global_bin.mkdir()
        preexisting_curl = global_bin / "curl"
        preexisting_curl.write_text("#!/bin/sh\necho STOCK_ALPINE_CURL\n", encoding="utf-8")
        os.chmod(preexisting_curl, 0o755)
        fake_apk_install = fake_etc / "kw-apk-install"
        fake_apk_install.write_text("#!/bin/sh\necho SHOULD_BE_REPLACED_BY_OFFLINE_STUB\nexit 0\n", encoding="utf-8")
        os.chmod(fake_apk_install, 0o755)

        boot_env = {
            **run_env,
            "NEXUS_GLOBAL_BIN_DIR": str(global_bin),
            "NEXUS_GLOBAL_LIB_DIR": str(global_lib),
            "NEXUS_ETC_DIR": str(fake_etc),
        }
        boot_res = subprocess.run(
            ["sh", str(app_dir / "bootstrap-console.sh")],
            cwd=str(glob_cwd),
            env=boot_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(boot_res.returncode, 0, boot_res.stderr)
        self.assertIn("export KW_AUTO_APK=0", (fake_etc / "profile.d" / "kw-nexus.sh").read_text(encoding="utf-8"))
        apk_stub_res = subprocess.run([str(fake_apk_install), "missing-tool"], capture_output=True, text=True, timeout=5)
        self.assertEqual(apk_stub_res.returncode, 127)
        self.assertIn("sh: missing-tool: not found", apk_stub_res.stderr)
        self.assertFalse(preexisting_curl.is_symlink(), "global bootstrap must never overwrite stock /usr/local/bin/curl")
        self.assertIn("STOCK_ALPINE_CURL", preexisting_curl.read_text(encoding="utf-8"))
        for expected_global in ("codex", "pi", "git", "rg", "python3", "custom-agent-cli"):
            self.assertTrue((global_bin / expected_global).is_symlink(), f"missing global console shim: {expected_global}")
        for forbidden_global in ("*", "decoy-from-glob", ".hidden", "../escape", "sh", "ls", "nexus-exec"):
            self.assertFalse((global_bin / forbidden_global).exists() or (global_bin / forbidden_global).is_symlink())

        # Pipe invocation of global console shim omits --tty; real PTY invocation passes --tty AND restores termios!
        pipe_codex = subprocess.run(
            [str(global_bin / "codex"), "--version"],
            env=run_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(pipe_codex.returncode, 0, pipe_codex.stderr)
        self.assertEqual(pipe_codex.stdout.strip(), "POD_ROUTED:[--cwd][/work][--][codex][--version]")

        import pty
        import select
        import termios

        def _run_in_pty(cmd: list[str], env: dict[str, str]) -> tuple[int, str, int]:
            master_fd, slave_fd = pty.openpty()
            before_lflag = termios.tcgetattr(slave_fd)[3]
            proc = subprocess.Popen(
                cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
            )
            os.close(slave_fd)
            buf = bytearray()
            deadline = time.monotonic() + 8.0
            try:
                while time.monotonic() < deadline:
                    r, _, _ = select.select([master_fd], [], [], 0.1)
                    if master_fd in r:
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf.extend(chunk)
                    if proc.poll() is not None:
                        while select.select([master_fd], [], [], 0.05)[0]:
                            try:
                                chunk = os.read(master_fd, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            buf.extend(chunk)
                        break
                rc = proc.wait(timeout=3.0)
                after_lflag = termios.tcgetattr(master_fd)[3]
            finally:
                os.close(master_fd)
            return rc, buf.decode("utf-8", errors="replace"), (after_lflag & (termios.ECHO | termios.ICANON)) - (before_lflag & (termios.ECHO | termios.ICANON))

        for label, pty_cmd, expected_marker in (
            ("console-codex", [str(global_bin / "codex")], "POD_ROUTED:[--tty][--cwd][/work][--][codex]"),
            ("console-pi", [str(global_bin / "pi")], "POD_ROUTED:[--tty][--cwd][/work][--][pi]"),
            ("pod-shell-codex", [str(shim_dir / "codex")], "POD_ROUTED:[--tty][--cwd][/work][--][codex]"),
            ("pod-shell-pi", [str(shim_dir / "pi")], "POD_ROUTED:[--tty][--cwd][/work][--][pi]"),
            (
                "routing-sh-pod-codex",
                ["sh", "-c", f'. "{app_dir / "routing-sh"}" >/dev/null && pod codex'],
                "POD_ROUTED:[--tty][--cwd][/work][--][codex]",
            ),
        ):
            rc_pty, out_pty, lflag_delta = _run_in_pty(pty_cmd, run_env)
            self.assertEqual(rc_pty, 0, f"{label} failed: {out_pty!r}")
            self.assertIn(expected_marker, out_pty, f"{label} did not pass --tty: {out_pty!r}")
            self.assertEqual(lflag_delta, 0, f"{label} did not restore TTY ECHO/ICANON state")

        # Verify web/src/nexus-exec.ts auto-detects interactive TTY while honoring --stdio, and boot.ts runs BOOTSTRAP_CONSOLE_SH.
        self.assertIn("const autoTty = Boolean(ctx.isTTY?.stdin && ctx.isTTY?.stdout);", patch_text)
        self.assertIn("const useTty = !wantStdio && (wantTty || autoTty);", patch_text)
        self.assertIn("execAsRoot(readyVm, BOOTSTRAP_CONSOLE_SH", patch_text)

        # 2. Verify `/desktop/` shell HTML & JS invariants (slim topbar, default-collapsed rail, popover drawer, blur dismiss, zero localStorage).
        desktop_html = (DESKTOP_DIR / "ui" / "index.html").read_text(encoding="utf-8")
        desktop_js = (DESKTOP_DIR / "ui" / "desktop.js").read_text(encoding="utf-8")
        self.assertIn('class="fx-side" id="nexus-sidebar" data-rail="true"', desktop_html)
        self.assertIn('popovertarget="connection-drawer"', desktop_html)
        self.assertIn('id="connection-drawer" class="diag-popover" popover="auto" role="dialog"', desktop_html)
        self.assertIn('class="fx-skip"', desktop_html)
        self.assertIn('window.addEventListener("blur"', desktop_js)
        self.assertIn("Open Terminal (__TERMINAL_LABEL__)", desktop_html)
        for required_id in (
            'id="btn-handover-now"',
            'id="btn-reconnect-wisp"',
            'id="btn-toggle-log"',
            'id="btn-toggle-inspector"',
            'id="vm-canvas"',
            'id="btn-sidebar-toggle"',
        ):
            self.assertIn(required_id, desktop_html)
        self.assertNotIn("localStorage", desktop_js, "desktop.js must never write localStorage (RAM-only guarantee)")

    def test_codex_wrapper_injects_no_daemon_and_seeds_airgapped_config(self) -> None:
        import tomllib

        wrapper = WORKBENCH_DIR / "codex-wrapper.sh"
        self.assertTrue(wrapper.is_file(), "codex-wrapper.sh must exist")
        chk = subprocess.run(["sh", "-n", str(wrapper)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        mock_real = self.tmp_dir / "mock-real-codex"
        mock_real.write_text(
            "#!/bin/sh\n"
            "printf 'ARGV:'\n"
            "for a in \"$@\"; do printf '[%s]' \"$a\"; done\n"
            "printf '\\n'\n",
            encoding="utf-8",
        )
        os.chmod(mock_real, 0o755)

        home_dir = self.tmp_dir / "codex-user-home"
        home_dir.mkdir()
        codex_home = home_dir / ".codex"
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home_dir),
            "CODEX_HOME": str(codex_home),
            "NEXUS_CODEX_REAL_BIN": str(mock_real),
        }

        def _invoke(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
            run_env = dict(env)
            if extra_env:
                run_env.update(extra_env)
            return subprocess.run(["sh", str(wrapper), *args], env=run_env, capture_output=True, text=True, timeout=10)

        # 1. Bare `codex` auto-creates missing CODEX_HOME, seeds air-gapped config.toml, and injects `--no-daemon`.
        bare = _invoke([])
        self.assertEqual(bare.returncode, 0, bare.stderr)
        self.assertEqual(bare.stdout.strip(), "ARGV:[--no-daemon]")
        self.assertTrue(codex_home.is_dir())
        seeded_cfg = tomllib.loads((codex_home / "config.toml").read_text(encoding="utf-8"))
        self.assertIs(seeded_cfg["check_for_update_on_startup"], False)
        self.assertIs(seeded_cfg["features"]["daemon_auto_start"], False)
        self.assertIs(seeded_cfg["features"]["plugins"], False)
        self.assertEqual((codex_home / "config.toml").stat().st_mode & 0o777, 0o600)

        # 2. Existing custom/gateway config.toml is preserved (never clobbered by wrapper).
        custom_marker = 'check_for_update_on_startup = false\nmodel_provider = "nexus_gateway"\n'
        (codex_home / "config.toml").write_text(custom_marker, encoding="utf-8")
        _invoke(["--version"])
        self.assertEqual((codex_home / "config.toml").read_text(encoding="utf-8"), custom_marker)

        # 3. Interactive invocations inject `--no-daemon`; duplicates, `--remote`, and non-TUI subcommands do NOT!
        cases: list[tuple[list[str], str]] = [
            (["resume"], "ARGV:[--no-daemon][resume]"),
            (["resume", "--last"], "ARGV:[--no-daemon][resume][--last]"),
            (["fork", "--last"], "ARGV:[--no-daemon][fork][--last]"),
            (["agents"], "ARGV:[--no-daemon][agents]"),
            (["-m", "default", "fix bug"], "ARGV:[--no-daemon][-m][default][fix bug]"),
            (["-C", "/work"], "ARGV:[--no-daemon][-C][/work]"),
            (["--", "-prompt"], "ARGV:[--no-daemon][--][-prompt]"),
            (["--", "--help"], "ARGV:[--no-daemon][--][--help]"),
            (["--no-daemon"], "ARGV:[--no-daemon]"),
            (["resume", "--no-daemon"], "ARGV:[resume][--no-daemon]"),
            (["--remote", "ws://127.0.0.1:9999"], "ARGV:[--remote][ws://127.0.0.1:9999]"),
            (["--remote=ws://127.0.0.1:9999"], "ARGV:[--remote=ws://127.0.0.1:9999]"),
            (["--version"], "ARGV:[--version]"),
            (["-V"], "ARGV:[-V]"),
            (["--help"], "ARGV:[--help]"),
            (["-h"], "ARGV:[-h]"),
            (["help"], "ARGV:[help]"),
            (["doctor"], "ARGV:[doctor]"),
            (["doctor", "--json"], "ARGV:[doctor][--json]"),
            (["-c", "model=default", "doctor"], "ARGV:[-c][model=default][doctor]"),
            (["exec", "--help"], "ARGV:[exec][--help]"),
            (["exec", "summarize"], "ARGV:[exec][summarize]"),
            (["e", "summarize"], "ARGV:[e][summarize]"),
            (["review"], "ARGV:[review]"),
            (["features", "list"], "ARGV:[features][list]"),
            (["completion", "bash"], "ARGV:[completion][bash]"),
            (["app-server"], "ARGV:[app-server]"),
            (["exec-server", "--listen", "stdio"], "ARGV:[exec-server][--listen][stdio]"),
        ]
        for argv, expected in cases:
            res = _invoke(argv)
            self.assertEqual(res.returncode, 0, f"argv={argv}: {res.stderr}")
            self.assertEqual(res.stdout.strip(), expected, f"unexpected wrapper argv for {argv}")

        # 4. Symlinked config.toml is never overwritten by the wrapper.
        sym_home = self.tmp_dir / "sym-codex-home"
        sym_home.mkdir()
        outside = self.tmp_dir / "outside-keep.toml"
        outside.write_text("KEEP_ME\n", encoding="utf-8")
        (sym_home / "config.toml").symlink_to(outside)
        res_sym = _invoke(["--version"], extra_env={"CODEX_HOME": str(sym_home)})
        self.assertEqual(res_sym.returncode, 0, res_sym.stderr)
        self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP_ME\n")


if __name__ == "__main__":
    unittest.main()
