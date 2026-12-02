#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Comprehensive end-to-end tests for Terminal Broker, warm-pool throwaway reset,
multi-user isolation, exact Stream group matching, HTTP/WS hardening, tmux disconnect/reattach
persistence, nexus-attach CLI (`/ws/attach/<id>` + `X-Nexus-Attach-Token`), session_agent
per-pod Secret & HMAC latch, and KubernetesWarmPoolBackend provenance + live WS PTY proxying.
"""

from __future__ import annotations

import asyncio
import base64
import copy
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
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator, compute_owner_sub_hash, validate_dev_login_bind  # noqa: E402
from backends import LocalPtyBackend  # noqa: E402
from broker import ConnectedClient, MAX_CLIENTS_PER_SESSION, TerminalBroker  # noqa: E402
from k8s_backend import (  # noqa: E402
    KubernetesWarmPoolBackend,
    SessionPodConfig,
    audit_warm_pod_security,
    build_warm_pod_manifest,
)
from session_agent import SessionAgentServer, compute_agent_signature  # noqa: E402
from ws_protocol import (  # noqa: E402
    OP_BINARY,
    OP_TEXT,
    AsyncWebSocketClient,
    AsyncWebSocketServerConn,
    SyncWebSocketClient,
    WebSocketClosed,
    WebSocketError,
    encode_frame,
    sanitize_close_code,
)

BUILT_WORKBENCH_IMAGE = (
    "registry.example.invalid/spiegel/nexus-workspaces/terminal-workbench:"
    "3.15.2-alpine3.24@sha256:1111111111111111111111111111111111111111111111111111111111111111"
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
    follow_redirects: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    raw_body: bytes | None = None
    if isinstance(body, dict):
        raw_body = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        raw_body = body
    req = Request(url, data=raw_body, headers=hdrs, method=method)
    opener = build_opener() if follow_redirects else build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=10.0) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read()
    except HTTPError as err:
        try:
            resp_headers = {k.lower(): v for k, v in err.headers.items()}
            data = err.read()
            return err.code, resp_headers, data
        finally:
            err.close()


def _raw_http_status(host: str, port: int, raw_request: bytes) -> int:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        buf = bytearray()
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
    first_line = buf.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    parts = first_line.split(" ")
    if len(parts) < 2 or not parts[1].isdigit():
        raise AssertionError(f"unexpected raw HTTP status line: {first_line!r}")
    return int(parts[1])


def _origin_for(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def _wait_for_output(ws: SyncWebSocketClient, needle: bytes, timeout: float = 6.0) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        try:
            msg = ws.recv(timeout=min(0.4, rem))
        except socket.timeout:
            continue
        if msg.opcode == OP_BINARY:
            buf.extend(msg.payload)
            if needle in buf:
                return bytes(buf)
    raise AssertionError(f"timed out waiting for {needle!r}; captured: {bytes(buf)!r}")


def _wait_for_control(ws: SyncWebSocketClient, expected_type: str, timeout: float = 5.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        try:
            msg = ws.recv(timeout=min(0.4, rem))
        except socket.timeout:
            continue
        if msg.opcode == OP_TEXT:
            data = json.loads(msg.text)
            if isinstance(data, dict) and data.get("type") == expected_type:
                return data
    raise AssertionError(f"timed out waiting for WS control frame type={expected_type!r}")


def _spawn_broker_subprocess(
    extra_args: list[str],
    *,
    env_overrides: dict[str, str] | None = None,
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    env = dict(os.environ)
    env["NEXUS_LEAKED_TEST_SECRET"] = "should-never-enter-sandbox"
    if env_overrides:
        env.update(env_overrides)
    cmd = [
        sys.executable,
        str(WORKBENCH_DIR / "broker.py"),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        *extra_args,
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdout is not None
    ready_line = ""
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line:
            ready_line = line.strip()
            break
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"broker exited early ({proc.returncode}): {err}")
        time.sleep(0.05)
    if not ready_line:
        proc.kill()
        raise RuntimeError("broker did not emit ready JSON line")
    return proc, json.loads(ready_line)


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


class TestTerminalWorkbenchRuntime(unittest.TestCase):
    """End-to-end runtime verification of broker, isolation, warm pool, persistence, CLI, and K8s backend."""

    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test-twb-"))
        self.template_dir = self.tmp_dir / "template"
        self.template_dir.mkdir(parents=True, exist_ok=True)
        (self.template_dir / "starter.txt").write_text("CLEAN_STARTER_MARKER\n", encoding="utf-8")
        self.procs: list[subprocess.Popen[Any]] = []

    def tearDown(self) -> None:
        for p in reversed(self.procs):
            _stop_proc(p)
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _start_cluster_broker(self, extra: list[str] | None = None) -> tuple[str, int, dict[str, Any]]:
        args = [
            "--backend",
            "local-tmux" if shutil.which("tmux") else "local-pty",
            "--allow-unverified-local-headers",
            "--warm-pool-size",
            "3",
            "--max-sessions-per-user",
            "2",
            "--max-total-sessions",
            "8",
            "--workspace-template",
            str(self.template_dir),
            "--allowed-roles",
            "admin,developer,gitops",
            *(extra or []),
        ]
        proc, info = _spawn_broker_subprocess(args)
        self.procs.append(proc)
        port = int(info["port"])
        return f"http://127.0.0.1:{port}", port, info

    def test_dev_login_refuses_non_loopback_cluster_env_and_unguarded_local_headers(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.0.2.10", "example.invalid"):
            with self.assertRaises(ValueError):
                validate_dev_login_bind(bad_host, True)
            res = subprocess.run(
                [sys.executable, str(WORKBENCH_DIR / "broker.py"), "--dev-login", "--host", bad_host, "--port", "0"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0, f"--dev-login must refuse non-loopback host {bad_host}")
            self.assertIn("loopback", res.stderr.lower())

        env = dict(os.environ, NEXUS_CLUSTER_MODE="1")
        res_cluster = subprocess.run(
            [sys.executable, str(WORKBENCH_DIR / "broker.py"), "--dev-login", "--host", "127.0.0.1", "--port", "0"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertNotEqual(res_cluster.returncode, 0)
        self.assertIn("forbidden", res_cluster.stderr.lower())

        # H5: Local backend without --dev-login, NEXUS_CLUSTER_MODE=1, or --allow-unverified-local-headers fails closed.
        clean_env = {k: v for k, v in os.environ.items() if k != "NEXUS_CLUSTER_MODE"}
        res_unguarded = subprocess.run(
            [sys.executable, str(WORKBENCH_DIR / "broker.py"), "--backend", "local-pty", "--host", "127.0.0.1", "--port", "0"],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=10,
        )
        self.assertNotEqual(res_unguarded.returncode, 0)
        self.assertIn("refuses unverified", res_unguarded.stderr.lower())

        # Polish: --allow-unverified-local-headers refuses non-loopback host bind!
        res_nonloop = subprocess.run(
            [
                sys.executable,
                str(WORKBENCH_DIR / "broker.py"),
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
            ],
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=10,
        )
        self.assertNotEqual(res_nonloop.returncode, 0)
        self.assertIn("loopback", res_nonloop.stderr.lower())

    def test_dev_login_loopback_cookie_sso_dns_rebinding_and_user_switch(self) -> None:
        proc, info = _spawn_broker_subprocess(["--dev-login", "--warm-pool-size", "1", "--backend", "auto"])
        self.procs.append(proc)
        port = int(info["port"])
        base = f"http://127.0.0.1:{port}"

        # H5: DNS-rebinding Host header refused with 403 in --dev-login mode.
        st_rebind = _raw_http_status(
            "127.0.0.1",
            port,
            f"GET /login HTTP/1.1\r\nHost: attacker.rebind.invalid:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        self.assertEqual(st_rebind, 403)

        # Unauthenticated `/` redirects to `/login`.
        st, hdrs, _ = _http_req(f"{base}/")
        self.assertEqual(st, 302)
        self.assertEqual(hdrs.get("location"), "/login")

        # `/login` renders clean dark-mode persona picker without external CDNs.
        st, hdrs, body = _http_req(f"{base}/login")
        self.assertEqual(st, 200)
        html_text = body.decode("utf-8")
        self.assertIn("alice", html_text)
        self.assertIn("bob", html_text)
        self.assertIn("carol", html_text)

        # Sign in as alice -> HttpOnly; SameSite=Lax HMAC-signed cookie.
        st, hdrs, _ = _http_req(
            f"{base}/login",
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base},
            body=urlencode({"persona": "alice"}).encode("utf-8"),
        )
        self.assertEqual(st, 302)
        set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0]

        st, _, me_raw = _http_req(f"{base}/api/me", headers={"Cookie": cookie_pair})
        self.assertEqual(st, 200)
        me = json.loads(me_raw)
        self.assertEqual(me["username"], "alice")
        self.assertEqual(me["owner_sub_hash"], compute_owner_sub_hash("dev-sub-alice-01"))
        self.assertEqual(me["auth_source"], "dev-cookie")

        # Tampered cookie fails closed with 401.
        st_bad, _, _ = _http_req(f"{base}/api/me", headers={"Cookie": cookie_pair + "tamper"})
        self.assertEqual(st_bad, 401)

        # Cookie mutation without Origin or X-Requested-With is blocked (CSRF guard).
        st_csrf, _, _ = _http_req(
            f"{base}/api/sessions",
            method="POST",
            headers={"Cookie": cookie_pair},
            body={},
        )
        self.assertEqual(st_csrf, 403)

        # Switch user to bob via JSON login.
        st, hdrs, _ = _http_req(
            f"{base}/login",
            method="POST",
            headers={"Origin": base},
            body={"persona": "bob"},
        )
        self.assertEqual(st, 200)
        bob_cookie = hdrs["set-cookie"].split(";", 1)[0]
        st, _, bob_raw = _http_req(f"{base}/api/me", headers={"Cookie": bob_cookie})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(bob_raw)["username"], "bob")

        # Logout clears cookie.
        st, hdrs, _ = _http_req(f"{base}/logout", headers={"Cookie": bob_cookie})
        self.assertEqual(st, 302)
        self.assertIn("Max-Age=0", hdrs.get("set-cookie", ""))

    def test_cluster_auth_exact_stream_groups_http_smuggling_csrf_and_cswsh(self) -> None:
        base, port, _ = self._start_cluster_broker(
            [
                "--group-scheme",
                "/{factory}/{stream}/{role}",
                "--factory-name",
                "sample-factory",
                "--stream-name",
                "s1",
            ]
        )
        alice_hdrs = {
            "X-Forwarded-User": "sub-alice-cluster",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "/sample-factory/s1/admin",
        }
        alice_mut = {**alice_hdrs, **XHR_HDR}
        wrong_stream_hdrs = {
            "X-Forwarded-User": "sub-cross-stream",
            "X-Forwarded-Preferred-Username": "eve",
            # H1: Same role suffix `/admin` in ANOTHER Stream MUST be rejected!
            "X-Forwarded-Groups": "/sample-factory/other-stream/admin",
        }
        outsider_hdrs = {
            "X-Forwarded-User": "sub-outsider",
            "X-Forwarded-Preferred-Username": "mallory",
            "X-Forwarded-Groups": "/sample-factory/s1/viewer",
        }

        # Fail-closed 401 when X-Forwarded-User is absent.
        for path in ("/", "/api/me", "/api/sessions", "/api/pool"):
            st, _, _ = _http_req(f"{base}{path}")
            self.assertEqual(st, 401, f"cluster mode must return 401 on {path} without X-Forwarded-User")

        # Dev-login routes are 404 in cluster mode.
        for dev_path in ("/login", "/logout"):
            st, _, _ = _http_req(f"{base}{dev_path}")
            self.assertEqual(st, 404)

        # H1: Exact Stream group enforcement rejects wrong-stream admin and wrong-role viewer.
        st_wrong_stream, _, _ = _http_req(f"{base}/api/me", headers=wrong_stream_hdrs)
        self.assertEqual(st_wrong_stream, 403)
        st_outsider, _, _ = _http_req(f"{base}/api/me", headers=outsider_hdrs)
        self.assertEqual(st_outsider, 403)
        st_ok, _, _ = _http_req(f"{base}/api/me", headers=alice_hdrs)
        self.assertEqual(st_ok, 200)

        # H5: Cluster-mode state mutation WITHOUT Origin or X-Requested-With returns 403!
        st_no_csrf, _, _ = _http_req(f"{base}/api/sessions", method="POST", headers=alice_hdrs, body={})
        self.assertEqual(st_no_csrf, 403)

        # H5: HTTP smuggling guards: Transfer-Encoding and duplicate singleton headers return 400.
        st_te = _raw_http_status(
            "127.0.0.1",
            port,
            (
                f"POST /api/sessions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "Transfer-Encoding: chunked\r\nX-Forwarded-User: a\r\n\r\n"
            ).encode("ascii"),
        )
        self.assertEqual(st_te, 400)
        # Non-ASCII Unicode digits in Content-Length (e.g. '²' = 0xb2 in latin-1) MUST return 400 cleanly!
        st_ucl = _raw_http_status(
            "127.0.0.1",
            port,
            f"POST /api/sessions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: ".encode("ascii")
            + b"\xb2"
            + b"\r\nX-Forwarded-User: a\r\n\r\n",
        )
        self.assertEqual(st_ucl, 400)
        for dup_hdr in (
            "X-Forwarded-User: a\r\nX-Forwarded-User: b",
            "Origin: http://127.0.0.1:1\r\nOrigin: http://127.0.0.1:2",
            "Cookie: a=1\r\nCookie: b=2",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site",
        ):
            st_dup = _raw_http_status(
                "127.0.0.1",
                port,
                f"GET /api/me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{dup_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(st_dup, 400, f"duplicate header must return 400: {dup_hdr!r}")

        # Client-supplied owner override rejected with 400.
        for bad_key in ("owner", "owner_sub_hash", "sub", "user"):
            st, _, _ = _http_req(
                f"{base}/api/sessions",
                method="POST",
                headers=alice_mut,
                body={bad_key: "forged"},
            )
            self.assertEqual(st, 400, f"client override key {bad_key} must be rejected")

        # Cross-origin mutation and HTTP Origin behind HTTPS X-Forwarded-Proto rejected with 403.
        st_xo, _, _ = _http_req(
            f"{base}/api/sessions",
            method="POST",
            headers={**alice_hdrs, "Origin": "https://evil.example.invalid"},
            body={},
        )
        self.assertEqual(st_xo, 403)
        st_scheme, _, _ = _http_req(
            f"{base}/api/sessions",
            method="POST",
            headers={**alice_hdrs, "X-Forwarded-Proto": "https", "Origin": _origin_for(port)},
            body={},
        )
        self.assertEqual(st_scheme, 403)

        # Strict CSP (M5: connect-src 'self', zero ws:/wss:) & security headers on `/` and static assets.
        for asset_path in ("/", "/assets/app.js", "/assets/terminal.js", "/assets/styles.css"):
            st, hdrs, _ = _http_req(f"{base}{asset_path}", headers=alice_hdrs)
            self.assertEqual(st, 200, f"expected 200 for {asset_path}")
            csp = hdrs.get("content-security-policy", "")
            self.assertIn("script-src 'self'", csp)
            self.assertIn("connect-src 'self'", csp)
            self.assertNotIn("ws:", csp)
            self.assertNotIn("wss:", csp)
            self.assertNotIn("unsafe-inline", csp)
            self.assertNotIn("unsafe-eval", csp)
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("cache-control"), "no-store")

        # Zero external CDN URLs, zero innerHTML, zero eval( in UI files.
        for ui_file in sorted((WORKBENCH_DIR / "ui").iterdir()):
            content = ui_file.read_text(encoding="utf-8")
            self.assertNotRegex(content, r"https?://", f"external URL found in {ui_file.name}")
            self.assertNotIn("innerHTML", content, f"innerHTML forbidden in {ui_file.name}")
            self.assertNotRegex(content, r"\beval\s*\(", f"eval forbidden in {ui_file.name}")

        # CSWSH protection on `/ws/sessions/<id>`: missing Origin, cross-origin Origin, and HTTP-over-HTTPS all 403.
        st, _, created_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice_mut, body={})
        self.assertEqual(st, 201)
        sid = json.loads(created_raw)["session_id"]

        for label, bad_ws_hdrs in (
            ("missing-origin", alice_hdrs),
            ("cross-origin", {**alice_hdrs, "Origin": "https://evil.example.invalid"}),
            ("http-origin-behind-https", {**alice_hdrs, "X-Forwarded-Proto": "https", "Origin": _origin_for(port)}),
        ):
            with self.assertRaises(WebSocketError, msg=f"CSWSH case {label} must fail") as ctx:
                SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=bad_ws_hdrs)
            self.assertIn("403", str(ctx.exception))

        # Matching same-origin Origin succeeds cleanly.
        ws_ok = SyncWebSocketClient.connect(
            "127.0.0.1", port, f"/ws/sessions/{sid}", headers={**alice_hdrs, "Origin": _origin_for(port)}
        )
        try:
            ready = _wait_for_control(ws_ok, "ready")
            self.assertEqual(ready["session_id"], sid)
        finally:
            ws_ok.close()

    def test_multi_user_isolation_concurrent_tuis_and_cross_user_404(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-iso",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "admin",
            "Origin": _origin_for(port),
        }
        bob = {
            "X-Forwarded-User": "sub-bob-iso",
            "X-Forwarded-Preferred-Username": "bob",
            "X-Forwarded-Groups": "gitops",
            "Origin": _origin_for(port),
        }

        # Alice claims 2 simultaneous sessions (reaches maxSessionsPerUser=2), Bob claims 1.
        st1, _, r1 = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={"title": "Alice-1"})
        st2, _, r2 = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={"title": "Alice-2"})
        st3, _, _ = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={"title": "Alice-3"})
        st_b, _, rb = _http_req(f"{base}/api/sessions", method="POST", headers=bob, body={"title": "Bob-1"})
        self.assertEqual((st1, st2, st3, st_b), (201, 201, 429, 201))

        a1, a2, b1 = json.loads(r1), json.loads(r2), json.loads(rb)
        self.assertEqual(a1["owner_sub_hash"], compute_owner_sub_hash("sub-alice-iso"))
        self.assertEqual(b1["owner_sub_hash"], compute_owner_sub_hash("sub-bob-iso"))
        self.assertNotEqual(a1["owner_sub_hash"], b1["owner_sub_hash"])
        self.assertEqual(len({a1["slot_id"], a2["slot_id"], b1["slot_id"]}), 3)
        if shutil.which("tmux"):
            self.assertEqual(a1["backend"], "local-tmux")
            sockets = {
                a1["isolation"]["tmux_socket"],
                a2["isolation"]["tmux_socket"],
                b1["isolation"]["tmux_socket"],
            }
            self.assertEqual(len(sockets), 3)

        # Listing sessions strictly isolated per caller.
        _, _, list_a = _http_req(f"{base}/api/sessions", headers=alice)
        _, _, list_b = _http_req(f"{base}/api/sessions", headers=bob)
        self.assertEqual({s["session_id"] for s in json.loads(list_a)["sessions"]}, {a1["session_id"], a2["session_id"]})
        self.assertEqual({s["session_id"] for s in json.loads(list_b)["sessions"]}, {b1["session_id"]})

        # Cross-user REST access returns uniform 404 (no existence oracle).
        for method, path in (
            ("GET", f"/api/sessions/{a1['session_id']}"),
            ("POST", f"/api/sessions/{a1['session_id']}/reset"),
            ("POST", f"/api/sessions/{a1['session_id']}/attach-token"),
            ("DELETE", f"/api/sessions/{a1['session_id']}"),
        ):
            st_x, _, _ = _http_req(f"{base}{path}", method=method, headers=bob, body={} if method == "POST" else None)
            self.assertEqual(st_x, 404, f"cross-user {method} {path} must return 404")

        # Cross-user WebSocket attach refused with 404.
        with self.assertRaises(WebSocketError) as ctx:
            SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{a1['session_id']}", headers=bob)
        self.assertIn("404", str(ctx.exception))

        # Run real commands simultaneously in Alice's and Bob's PTYs; verify isolated HOME & zero host secrets.
        ws_a = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{a1['session_id']}", headers=alice)
        ws_b = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{b1['session_id']}", headers=bob)
        try:
            _wait_for_control(ws_a, "ready")
            _wait_for_control(ws_b, "ready")
            ws_a.send_binary(b"echo ALICE_DATA > ~/only.txt && echo HOME_A=$HOME && echo SEC=${NEXUS_LEAKED_TEST_SECRET:-CLEAN}\r")
            ws_b.send_binary(b"echo BOB_DATA > ~/only.txt && cat ~/only.txt && echo HOME_B=$HOME\r")
            out_a = _wait_for_output(ws_a, b"SEC=CLEAN")
            out_b = _wait_for_output(ws_b, b"HOME_B=")
            self.assertIn(b"HOME_A=", out_a)
            self.assertNotIn(b"should-never-enter-sandbox", out_a)
            self.assertIn(b"BOB_DATA", out_b)
            self.assertNotIn(b"ALICE_DATA", out_b)
        finally:
            ws_a.close()
            ws_b.close()

    def test_warm_pool_throwaway_reset_wipes_dirty_state_and_replenishes(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-reset",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
            "Origin": _origin_for(port),
        }

        _, _, pool_raw = _http_req(f"{base}/api/pool", headers=alice)
        pool0 = json.loads(pool_raw)
        self.assertEqual(pool0["warm_pool_size"], 3)
        self.assertEqual(pool0["warm_ready"], 3)

        # Claim warm slot (M7: deterministic warm_hit assertion + generous CI latency ceiling).
        st, _, s_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st, 201)
        sess = json.loads(s_raw)
        self.assertTrue(sess["warm_hit"])
        self.assertLess(sess["claim_latency_ms"], 2000.0)
        sid = sess["session_id"]
        old_slot_id = sess["slot_id"]

        ws = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=alice)
        try:
            _wait_for_control(ws, "ready")
            ws.send_binary(
                b'cat ~/workspace/starter.txt && echo TAINTED_STATE > ~/dirty.tmp && '
                b'ls -1 ~/dirty.tmp && echo STEP1"_"DONE\r'
            )
            out1 = _wait_for_output(ws, b"STEP1_DONE")
            self.assertIn(b"CLEAN_STARTER_MARKER", out1)
            self.assertIn(b"dirty.tmp", out1)

            t0 = time.perf_counter()
            st_r, _, r_raw = _http_req(f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={})
            wall_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(st_r, 200)
            reset_data = json.loads(r_raw)
            self.assertTrue(reset_data["warm_hit"])
            self.assertLess(reset_data["reset_latency_ms"], 2000.0)
            self.assertLess(wall_ms, 2000.0)
            self.assertNotEqual(reset_data["slot_id"], old_slot_id)
            self.assertEqual(reset_data["reset_count"], 1)

            ev = _wait_for_control(ws, "session_reset")
            self.assertEqual(ev["slot_id"], reset_data["slot_id"])

            ws.send_binary(
                b'test ! -e ~/dirty.tmp && echo DIRTY_WIPED"_"OK && cat ~/workspace/starter.txt && echo STEP2"_"DONE\r'
            )
            out2 = _wait_for_output(ws, b"STEP2_DONE")
            self.assertIn(b"DIRTY_WIPED_OK", out2)
            self.assertIn(b"CLEAN_STARTER_MARKER", out2)
        finally:
            ws.close()

        deadline = time.monotonic() + 5.0
        replenished = False
        while time.monotonic() < deadline:
            _, _, pr = _http_req(f"{base}/api/pool", headers=alice)
            if json.loads(pr)["warm_ready"] == 3:
                replenished = True
                break
            time.sleep(0.1)
        self.assertTrue(replenished, "warm pool did not replenish back to warmPoolSize=3")

    def test_tmux_disconnect_reattach_persistence(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-persist",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
            "Origin": _origin_for(port),
        }
        st, _, s_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st, 201)
        sid = json.loads(s_raw)["session_id"]

        ws1 = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=alice)
        _wait_for_control(ws1, "ready")
        ws1.send_binary(b'(sleep 0.35; echo PERSIST_BG"_"SURVIVED >> ~/bg.log) &\r')
        ws1.send_binary(b'echo LAUNCHED"_"BG\r')
        _wait_for_output(ws1, b"LAUNCHED_BG")
        ws1.close()

        time.sleep(0.8)

        ws2 = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=alice)
        try:
            _wait_for_control(ws2, "ready")
            ws2.send_binary(b'cat ~/bg.log && echo AFTER_REATTACH"_"OK\r')
            out = _wait_for_output(ws2, b"AFTER_REATTACH_OK")
            self.assertIn(b"PERSIST_BG_SURVIVED", out)
        finally:
            ws2.close()

    def test_nexus_attach_cli_ws_attach_route_primary_header_and_single_use_token(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-cli",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
            "Origin": _origin_for(port),
        }
        bob = {
            "X-Forwarded-User": "sub-bob-cli",
            "X-Forwarded-Preferred-Username": "bob",
            "X-Forwarded-Groups": "developer",
            "Origin": _origin_for(port),
        }
        _, _, ra = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        _, _, rb = _http_req(f"{base}/api/sessions", method="POST", headers=bob, body={})
        sid_a = json.loads(ra)["session_id"]
        sid_b = json.loads(rb)["session_id"]

        st_tok, _, tok_raw = _http_req(
            f"{base}/api/sessions/{sid_a}/attach-token",
            method="POST",
            headers=alice,
            body={},
        )
        self.assertEqual(st_tok, 200)
        tok_data = json.loads(tok_raw)
        token = tok_data["token"]
        self.assertEqual(tok_data["expires_in"], 60)
        self.assertEqual(tok_data["ws_path"], f"/ws/attach/{sid_a}")

        # M1: Attach token MUST be refused on browser route `/ws/sessions/<id>` (401)!
        with self.assertRaises(WebSocketError) as ctx_wrong_route:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/ws/sessions/{sid_a}",
                headers={"X-Nexus-Attach-Token": token, "Origin": _origin_for(port)},
            )
        self.assertIn("401", str(ctx_wrong_route.exception))

        # M1: `/ws/attach/<id>` MUST strictly refuse X-Forwarded-* headers without an attach token (401)!
        with self.assertRaises(WebSocketError) as ctx_hdrs_on_attach:
            SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/attach/{sid_a}", headers=alice)
        self.assertIn("401", str(ctx_hdrs_on_attach.exception))

        # R2-L3: `/ws/attach/<id>` exempts missing Origin (CLI) but rejects mismatched Origin (403) without consuming token!
        with self.assertRaises(WebSocketError) as ctx_bad_origin_attach:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/ws/attach/{sid_a}",
                headers={"X-Nexus-Attach-Token": token, "Origin": "https://evil.example.invalid"},
            )
        self.assertIn("403", str(ctx_bad_origin_attach.exception))

        # R2-L2: Trailing-hyphen and >63-char session IDs rejected cleanly (404).
        for bad_sid in ("tui-trailing-", "a" * 64):
            with self.assertRaises(WebSocketError) as ctx_bad_sid:
                SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/attach/{bad_sid}", headers={"X-Nexus-Attach-Token": token})
            self.assertIn("404", str(ctx_bad_sid.exception))

        # Cross-session attach token refused with 403!
        with self.assertRaises(WebSocketError) as ctx_cross:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/ws/attach/{sid_b}",
                headers={"X-Nexus-Attach-Token": token},
            )
        self.assertIn("403", str(ctx_cross.exception))

        # Attach Browser WS to `/ws/sessions/<sid_a>` AND real `nexus-attach` CLI to `/ws/attach/<sid_a>`!
        ws_browser = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid_a}", headers=alice)
        cli_proc: subprocess.Popen[bytes] | None = None
        try:
            _wait_for_control(ws_browser, "ready")

            cli_env = dict(os.environ, NEXUS_ATTACH_TOKEN=token)
            cli_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(WORKBENCH_DIR / "nexus-attach"),
                    "--url",
                    base,
                    "--session",
                    sid_a,
                    "--token-env",
                    "NEXUS_ATTACH_TOKEN",
                    "--cols",
                    "92",
                    "--rows",
                    "26",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=cli_env,
            )
            self.procs.append(cli_proc)

            deadline = time.monotonic() + 5.0
            saw_two = False
            while time.monotonic() < deadline:
                _, _, s_now = _http_req(f"{base}/api/sessions/{sid_a}", headers=alice)
                kinds = {c["kind"] for c in json.loads(s_now)["attached_clients"]}
                if kinds == {"browser", "cli"}:
                    saw_two = True
                    break
                time.sleep(0.05)
            self.assertTrue(saw_two, "expected simultaneous browser + cli attachment on the same session")

            # Replaying the exact same single-use attach token MUST fail with 401!
            with self.assertRaises(WebSocketError) as ctx_replay:
                SyncWebSocketClient.connect(
                    "127.0.0.1",
                    port,
                    f"/ws/attach/{sid_a}",
                    headers={"X-Nexus-Attach-Token": token},
                )
            self.assertIn("401", str(ctx_replay.exception))

            assert cli_proc.stdin is not None and cli_proc.stdout is not None
            cli_proc.stdin.write(b'echo FROM_CLI"_"COATTACH && stty size && echo CLI_STEP1"_"DONE\r')
            cli_proc.stdin.flush()

            browser_out = _wait_for_output(ws_browser, b"CLI_STEP1_DONE", timeout=6.0)
            self.assertIn(b"FROM_CLI_COATTACH", browser_out)
            self.assertIn(b"26 92", browser_out)

            os.set_blocking(cli_proc.stdout.fileno(), False)
            cli_buf = bytearray()
            cli_deadline = time.monotonic() + 3.0
            while time.monotonic() < cli_deadline and b"FROM_CLI_COATTACH" not in cli_buf:
                try:
                    chunk = os.read(cli_proc.stdout.fileno(), 8192)
                    if chunk:
                        cli_buf.extend(chunk)
                except BlockingIOError:
                    time.sleep(0.03)
            self.assertIn(b"FROM_CLI_COATTACH", bytes(cli_buf))

            ws_browser.send_text(json.dumps({"type": "resize", "cols": 104, "rows": 30}))
            time.sleep(0.25)
            ws_browser.send_binary(b'stty size && echo RESIZE_SYNC"_"OK\r')
            browser_out2 = _wait_for_output(ws_browser, b"RESIZE_SYNC_OK", timeout=6.0)
            self.assertIn(b"30 104", browser_out2)

            # Secondary Authorization: Bearer fallback on `/ws/attach/<sid_a>` also works cleanly.
            st_tok2, _, tok2_raw = _http_req(
                f"{base}/api/sessions/{sid_a}/attach-token", method="POST", headers=alice, body={}
            )
            self.assertEqual(st_tok2, 200)
            tok2 = json.loads(tok2_raw)["token"]
            ws_bearer = SyncWebSocketClient.connect(
                "127.0.0.1", port, f"/ws/attach/{sid_a}", headers={"Authorization": f"Bearer {tok2}"}
            )
            try:
                _wait_for_control(ws_bearer, "ready")
            finally:
                ws_bearer.close()
        finally:
            ws_browser.close()
            if cli_proc is not None:
                _stop_proc(cli_proc)

    def test_ws_max_lifetime_pty_exit_bad_resize_and_client_cap(self) -> None:
        # 1. Verify --max-ws-lifetime-seconds closes idle WS cleanly with auth_expired + code 4401 (SPEC.md §5.10).
        proc_short, info_short = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--warm-pool-size",
                "1",
                "--max-ws-lifetime-seconds",
                "1",
            ]
        )
        self.procs.append(proc_short)
        port_s = int(info_short["port"])
        base_s = f"http://127.0.0.1:{port_s}"
        alice_s = {"X-Forwarded-User": "sub-life", "X-Forwarded-Preferred-Username": "alice", "Origin": _origin_for(port_s)}
        st, _, raw_s = _http_req(f"{base_s}/api/sessions", method="POST", headers=alice_s, body={})
        self.assertEqual(st, 201)
        sid_s = json.loads(raw_s)["session_id"]

        ws_life = SyncWebSocketClient.connect("127.0.0.1", port_s, f"/ws/sessions/{sid_s}", headers=alice_s)
        try:
            _wait_for_control(ws_life, "ready")
            ev = _wait_for_control(ws_life, "auth_expired", timeout=4.0)
            self.assertEqual(ev["session_id"], sid_s)
            closed_code = None
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                try:
                    ws_life.recv(timeout=0.5)
                except WebSocketClosed as exc:
                    closed_code = exc.code
                    break
                except socket.timeout:
                    continue
            self.assertEqual(closed_code, 4401)
        finally:
            ws_life.close()

        # 2. Verify PTY exit propagation (`session_closed`), bad resize tolerance (M5), and MAX_CLIENTS_PER_SESSION cap (M2).
        proc, info = _spawn_broker_subprocess(
            ["--backend", "local-pty", "--allow-unverified-local-headers", "--warm-pool-size", "2"]
        )
        self.procs.append(proc)
        port = int(info["port"])
        base = f"http://127.0.0.1:{port}"
        alice = {"X-Forwarded-User": "sub-cap", "X-Forwarded-Preferred-Username": "alice", "Origin": _origin_for(port)}
        st1, _, raw1 = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st1, 201)
        sid1 = json.loads(raw1)["session_id"]

        # Open MAX_CLIENTS_PER_SESSION clients; the next one MUST be rejected with 429!
        clients: list[SyncWebSocketClient] = []
        try:
            for _ in range(MAX_CLIENTS_PER_SESSION):
                c = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid1}", headers=alice)
                _wait_for_control(c, "ready")
                clients.append(c)
            with self.assertRaises(WebSocketError) as ctx_cap:
                SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid1}", headers=alice)
            self.assertIn("429", str(ctx_cap.exception))

            # M5: Malformed resize JSON does not crash the WS loop; subsequent ping -> pong succeeds.
            clients[0].send_text(json.dumps({"type": "resize", "cols": "not-an-int", "rows": None}))
            clients[0].send_text(json.dumps({"type": "ping"}))
            _wait_for_control(clients[0], "pong")
        finally:
            for c in clients:
                c.close()

        # M2: Shell exit inside local-pty sends `session_closed` and closes WS cleanly!
        st2, _, raw2 = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st2, 201)
        sid2 = json.loads(raw2)["session_id"]
        ws_exit = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid2}", headers=alice)
        try:
            _wait_for_control(ws_exit, "ready")
            ws_exit.send_binary(b"exit\r")
            ev_closed = _wait_for_control(ws_exit, "session_closed", timeout=5.0)
            self.assertEqual(ev_closed["session_id"], sid2)
        finally:
            ws_exit.close()

    def test_ws_protocol_agent_and_terminal_js_hardening(self) -> None:
        # M5: sanitize_close_code never echoes reserved codes 1004/1005/1006/1015.
        for reserved in (1004, 1005, 1006, 1015, 0, 999, 5000):
            self.assertEqual(sanitize_close_code(reserved), 1000)
        self.assertEqual(sanitize_close_code(1000), 1000)
        self.assertEqual(sanitize_close_code(4401), 4401)

        # M5: SyncWebSocketClient and AsyncWebSocketClient both reject masked server-to-client frames!
        s_a, s_b = socket.socketpair()
        try:
            s_a.sendall(encode_frame(OP_TEXT, b"bad-masked", masked=True))
            sync_client = SyncWebSocketClient(s_b)
            with self.assertRaises(WebSocketError) as ctx_m:
                sync_client.recv(timeout=2.0)
            self.assertIn("masked", str(ctx_m.exception).lower())
        finally:
            s_a.close()
            s_b.close()

        async def _test_async_masked_and_agent_hardening() -> None:
            reader = asyncio.StreamReader()
            reader.feed_data(encode_frame(OP_TEXT, b"bad-masked", masked=True))
            reader.feed_eof()

            class _DummyWriter:
                def write(self, data: bytes) -> None:
                    del data

                async def drain(self) -> None:
                    return None

                def close(self) -> None:
                    return None

                async def wait_closed(self) -> None:
                    return None

            ac = AsyncWebSocketClient(reader, _DummyWriter())  # type: ignore[arg-type]
            with self.assertRaises(WebSocketError):
                await ac.recv()

            # M5: SessionAgentServer rejects NaN/Inf/float timestamps and non-ASCII signatures cleanly (401).
            sec = secrets.token_hex(32)
            sec_file = self.tmp_dir / "agent.secret"
            sec_file.write_text(sec, encoding="utf-8")
            os.chmod(sec_file, 0o400)
            agent = SessionAgentServer(host="127.0.0.1", port=0, secret_file=sec_file, backend_mode="local-pty")
            await agent.start()
            try:
                for bad_ts, bad_sig in (
                    ("NaN", "deadbeef"),
                    ("inf", "deadbeef"),
                    ("1700000000.5", "deadbeef"),
                    (str(int(time.time())), "non-ascii-\u00e9"),
                ):
                    with self.assertRaises(WebSocketError) as ctx_a:
                        await AsyncWebSocketClient.connect(
                            "127.0.0.1",
                            agent.bound_port,
                            "/pty",
                            headers={
                                "X-Nexus-Agent-Timestamp": bad_ts,
                                "X-Nexus-Agent-Nonce": secrets.token_hex(16),
                                "X-Nexus-Agent-Signature": bad_sig,
                                "X-Nexus-Session-Id": "tui-abcdef123456",
                                "X-Nexus-Owner-Hash": "0123456789ab",
                            },
                        )
                    self.assertIn("401", str(ctx_a.exception))
            finally:
                await agent.shutdown()

        asyncio.run(_test_async_masked_and_agent_hardening())

        # M4: Verify terminal.js clamps CSI nX/nP/n@/nL/nM and strips ESC in bracketed paste.
        term_js = (WORKBENCH_DIR / "ui" / "terminal.js").read_text(encoding="utf-8")
        self.assertIn("Math.min(this.cols", term_js)
        self.assertIn("Math.min(this.rows", term_js)
        self.assertIn("replace(/\\x1b/g", term_js)
        if shutil.which("node"):
            js_probe = (
                "const fs=require('fs');"
                "let pasteCb=null,sent=[];"
                "global.window={addEventListener:()=>{},requestAnimationFrame:()=>{},getComputedStyle:()=>({paddingLeft:'0',paddingRight:'0',paddingTop:'0',paddingBottom:'0'})};"
                "global.document={createTextNode:(s)=>({text:s}),createElement:()=>({className:'',style:{},textContent:'',appendChild:()=>{},removeChild:()=>{},setAttribute:()=>{},getBoundingClientRect:()=>({width:80,height:16})})};"
                "eval(fs.readFileSync(process.argv[1],'utf8'));"
                "const el={tabIndex:0,textContent:'',scrollTop:0,scrollHeight:0,clientWidth:800,clientHeight:400,appendChild:()=>{},removeChild:()=>{},addEventListener:(ev,fn)=>{if(ev==='paste')pasteCb=fn;},getBoundingClientRect:()=>({width:800,height:400})};"
                "const t=new window.NexusTerminalEmulator(el,{onInput:(s)=>sent.push(s),onResize:()=>{}});"
                "t.writeText('\\x1b[999999@\\x1b[999999P\\x1b[999999X\\x1b[999999L\\x1b[999999M\\x1b[?2004h');"
                "if(t.state.grid.length!==t.rows||t.state.grid[0].length!==t.cols){process.exit(2);}"
                "pasteCb({preventDefault:()=>{},clipboardData:{getData:()=>'safe\\x1b[201~injected'}});"
                "t.pasteText('btn\\x1b[201~hack');"
                "if(sent.length!==2||sent[0]!=='\\x1b[200~safe[201~injected\\x1b[201~'||sent[1]!=='\\x1b[200~btn[201~hack\\x1b[201~'){process.exit(3);}"
            )
            res = subprocess.run(
                ["node", "-e", js_probe, str(WORKBENCH_DIR / "ui" / "terminal.js")],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, f"terminal.js DoS clamping check failed: {res.stderr}")

    def test_k8s_backend_provenance_per_pod_secrets_lifecycle_security_audit_and_readyz(self) -> None:
        """Tests C1 (provenance + per-pod 0400 Secret), H4 (orphan cleanup + shutdown), H6 (audit + no storm),
        M3 (reset failure cleanup/reattach), M6 (/readyz 503), and live WS PTY proxy to session_agent.py."""

        async def _run_k8s_e2e() -> None:
            label_prefix = "workspace.example.invalid"
            pod_cfg = SessionPodConfig(
                image=BUILT_WORKBENCH_IMAGE,
                runtime_class_name="kata-clh-runtime-rs",
                task_label="terminal",
                active_deadline_seconds=14400,
                node_selector={"kubernetes.io/arch": "amd64"},
                tolerations=[{"key": "workspace.example.invalid/kata", "operator": "Exists", "effect": "NoSchedule"}],
            )

            # Verify A5/A7/A8 & digest guards on build_warm_pod_manifest.
            with self.assertRaises(ValueError):
                build_warm_pod_manifest(
                    pod_name="bad-task",
                    namespace="terminal-workbench",
                    secret_name="bad-task-secret",
                    pod_config=SessionPodConfig(image=BUILT_WORKBENCH_IMAGE, task_label="betrieb"),
                    label_prefix=label_prefix,
                )

            pods_store: dict[str, dict[str, Any]] = {}
            secrets_store: dict[str, dict[str, Any]] = {}
            live_agents: dict[str, SessionAgentServer] = {}
            deleted_pods: list[str] = []
            deleted_secrets: list[str] = []
            created_pods_order: list[str] = []
            uid_counter = 100
            fail_readyz = False
            fail_delete_for_pod: set[str] = set()
            race_once_pod: set[str] = set()

            # Pre-seed an orphan pod from a previous broker instance -> H4: MUST be reaped on start()!
            orphan_pod = build_warm_pod_manifest(
                pod_name="term-orphan-prev",
                namespace="terminal-workbench",
                secret_name="term-orphan-prev-secret",
                pod_config=pod_cfg,
                label_prefix=label_prefix,
            )
            orphan_pod["metadata"]["uid"] = "uid-orphan-0"
            orphan_pod["metadata"]["resourceVersion"] = "1"
            orphan_pod["status"] = {"phase": "Running", "podIP": "127.0.0.1", "conditions": [{"type": "Ready", "status": "True"}]}
            pods_store["term-orphan-prev"] = orphan_pod

            async def _spawn_agent_for_pod(pod_name: str, secret_val: str) -> int:
                sf = self.tmp_dir / f"{pod_name}.secret"
                sf.write_text(secret_val, encoding="utf-8")
                os.chmod(sf, 0o400)
                ag = SessionAgentServer(host="127.0.0.1", port=0, secret_file=sf, backend_mode="local-pty")
                await ag.start()
                live_agents[pod_name] = ag
                return ag.bound_port

            loop = asyncio.get_running_loop()

            class _MockK8sTransport:
                def request(
                    self,
                    method: str,
                    path: str,
                    *,
                    body: dict[str, Any] | None = None,
                    content_type: str = "application/json",
                ) -> tuple[int, dict[str, Any]]:
                    nonlocal uid_counter
                    del content_type
                    if fail_readyz and "limit=1" in path:
                        return 503, {"message": "apiserver unreachable"}
                    if method == "GET" and "/pods?" in path:
                        items = list(pods_store.values())
                        if "warm-pool%3Dready" in path or "warm-pool=ready" in path:
                            items = [
                                p for p in items if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                            ]
                        return 200, {"items": [copy.deepcopy(p) for p in items]}
                    if method == "POST" and path.endswith("/pods") and body is not None:
                        uid_counter += 1
                        created = copy.deepcopy(body)
                        pname = created["metadata"]["name"]
                        created["metadata"]["uid"] = f"uid-{uid_counter}"
                        created["metadata"]["resourceVersion"] = str(uid_counter)
                        created["status"] = {
                            "phase": "Running",
                            "podIP": "127.0.0.1",
                            "conditions": [{"type": "Ready", "status": "True"}],
                        }
                        pods_store[pname] = created
                        created_pods_order.append(pname)
                        return 201, copy.deepcopy(created)
                    if method == "POST" and path.endswith("/secrets") and body is not None:
                        sname = body["metadata"]["name"]
                        secrets_store[sname] = copy.deepcopy(body)
                        # Boot a real SessionAgentServer wired to this exact per-pod Secret!
                        owner_pod = body["metadata"]["ownerReferences"][0]["name"]
                        raw_sec = base64.b64decode(body["data"]["secret"]).decode("utf-8")
                        fut = asyncio.run_coroutine_threadsafe(_spawn_agent_for_pod(owner_pod, raw_sec), loop)
                        ag_port = fut.result(timeout=10.0)
                        pods_store[owner_pod]["metadata"].setdefault("annotations", {})[
                            f"{label_prefix}/agent-port"
                        ] = str(ag_port)
                        return 201, copy.deepcopy(body)
                    if method == "PATCH" and "/pods/" in path and body is not None:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        if pname in race_once_pod:
                            race_once_pod.discard(pname)
                            return 409, {"message": "optimistic lock conflict"}
                        cur = pods_store.get(pname)
                        if cur is None:
                            return 404, {"message": "not found"}
                        patch_meta = body.get("metadata") or {}
                        if patch_meta.get("resourceVersion") != cur["metadata"]["resourceVersion"]:
                            return 409, {"message": "resourceVersion mismatch"}
                        cur["metadata"]["labels"].update(patch_meta.get("labels") or {})
                        cur["metadata"]["resourceVersion"] = str(int(cur["metadata"]["resourceVersion"]) + 1)
                        return 200, copy.deepcopy(cur)
                    if method == "GET" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        cur = pods_store.get(pname)
                        return (200, copy.deepcopy(cur)) if cur else (404, {"message": "not found"})
                    if method == "DELETE" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        if pname in fail_delete_for_pod:
                            return 500, {"message": "simulated delete error"}
                        pods_store.pop(pname, None)
                        deleted_pods.append(pname)
                        return 200, {"status": "Success"}
                    if method == "DELETE" and "/secrets/" in path:
                        sname = path.rsplit("/secrets/", 1)[1].split("?", 1)[0]
                        secrets_store.pop(sname, None)
                        deleted_secrets.append(sname)
                        return 200, {"status": "Success"}
                    return 404, {"message": f"unexpected {method} {path}"}

            backend = KubernetesWarmPoolBackend(
                namespace="terminal-workbench",
                pod_config=pod_cfg,
                label_prefix=label_prefix,
                warm_pool_size=2,
                transport=_MockK8sTransport(),
            )
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=Authenticator(dev_login=False),
                label_prefix=label_prefix,
            )
            await broker.start()
            base = f"http://127.0.0.1:{broker.bound_port}"
            alice = {
                "X-Forwarded-User": "sub-alice-k8s",
                "X-Forwarded-Preferred-Username": "alice",
                "X-Forwarded-Groups": "admin",
                "Origin": _origin_for(broker.bound_port),
            }
            alice_hash = compute_owner_sub_hash("sub-alice-k8s")
            bob_hash = compute_owner_sub_hash("sub-bob-k8s")

            try:
                # H4: Orphan pod from prior broker was reaped on start()!
                self.assertIn("term-orphan-prev", deleted_pods)
                self.assertEqual(len(created_pods_order), 2)
                pod1_name, pod2_name = created_pods_order[0], created_pods_order[1]

                # C1: Verify per-pod Secret created with Pod ownerReference and ZERO env secret in Pod spec!
                sec1 = secrets_store[f"{pod1_name}-secret"]
                self.assertEqual(sec1["metadata"]["ownerReferences"][0]["name"], pod1_name)
                self.assertEqual(sec1["metadata"]["ownerReferences"][0]["uid"], pods_store[pod1_name]["metadata"]["uid"])
                pod1_env_names = {e["name"] for e in pods_store[pod1_name]["spec"]["containers"][0]["env"]}
                self.assertNotIn("NEXUS_AGENT_SECRET", pod1_env_names)
                self.assertEqual(pods_store[pod1_name]["spec"]["activeDeadlineSeconds"], 14400)
                self.assertEqual(pods_store[pod1_name]["spec"]["runtimeClassName"], "kata-clh-runtime-rs")
                self.assertEqual(pods_store[pod1_name]["spec"]["tolerations"], pod_cfg.tolerations)

                # C1 + H6: Verify audit_warm_pod_security rejects every tampered/unready pod condition!
                base_good = copy.deepcopy(pods_store[pod1_name])
                good_uid = base_good["metadata"]["uid"]
                self.assertEqual(
                    audit_warm_pod_security(base_good, label_prefix, expected_image=BUILT_WORKBENCH_IMAGE, expected_uid=good_uid),
                    [],
                )
                for mutate in (
                    lambda p: p["metadata"].__setitem__("deletionTimestamp", "2026-11-28T00:00:00Z"),
                    lambda p: p["metadata"].__setitem__("uid", "uid-wrong"),
                    lambda p: p["status"].__setitem__("conditions", [{"type": "Ready", "status": "False"}]),
                    lambda p: p["spec"]["containers"][0].__setitem__("image", "evil.invalid/img@sha256:" + "9" * 64),
                    lambda p: p["spec"]["containers"][0]["securityContext"].__setitem__("runAsUser", 0),
                    lambda p: p["spec"]["containers"][0]["securityContext"].__setitem__("privileged", True),
                    lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].__setitem__("add", ["NET_RAW"]),
                    lambda p: p["spec"].__setitem__("initContainers", [{"name": "bad-init", "image": BUILT_WORKBENCH_IMAGE, "securityContext": {"privileged": True}}]),
                ):
                    bad = copy.deepcopy(base_good)
                    mutate(bad)
                    self.assertTrue(
                        audit_warm_pod_security(bad, label_prefix, expected_image=BUILT_WORKBENCH_IMAGE, expected_uid=good_uid)
                    )

                # C1: Plant a foreign pod labelled warm-pool=ready at the front of pods_store -> MUST BE IGNORED!
                foreign_pod = build_warm_pod_manifest(
                    pod_name="term-warm-foreign",
                    namespace="terminal-workbench",
                    secret_name="term-warm-foreign-secret",
                    pod_config=pod_cfg,
                    label_prefix=label_prefix,
                )
                foreign_pod["metadata"]["uid"] = "uid-foreign-evil"
                foreign_pod["metadata"]["resourceVersion"] = "5"
                foreign_pod["status"] = {"phase": "Running", "podIP": "127.0.0.1", "conditions": [{"type": "Ready", "status": "True"}]}
                # Also plant a Failed warm pod -> H6: must be reaped during replenishment!
                failed_pod = copy.deepcopy(foreign_pod)
                failed_pod["metadata"]["name"] = "term-warm-failed"
                failed_pod["status"] = {"phase": "Failed"}
                pods_store = {"term-warm-foreign": foreign_pod, "term-warm-failed": failed_pod, **pods_store}

                # Simulate 409 optimistic race on pod1_name -> broker skips foreign pod, hits 409 on pod1, claims pod2!
                race_once_pod.add(pod1_name)
                st, _, s_raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st, 201)
                sess = json.loads(s_raw)
                sid = sess["session_id"]
                self.assertEqual(sess["slot_id"], pod2_name)
                self.assertEqual(
                    pods_store[pod2_name]["metadata"]["labels"][f"{label_prefix}/warm-pool"], "claimed"
                )
                self.assertEqual(
                    pods_store[pod2_name]["metadata"]["labels"][f"{label_prefix}/owner-sub-hash"], alice_hash
                )
                self.assertEqual(
                    pods_store[pod2_name]["metadata"]["labels"][f"{label_prefix}/session-id"], sid
                )
                # Foreign pod untouched!
                self.assertEqual(
                    pods_store["term-warm-foreign"]["metadata"]["labels"][f"{label_prefix}/warm-pool"], "ready"
                )

                # Poll until async replenishment finishes: Failed pod reaped + new warm pod registered in _owned_pods;
                # H6: if an owned pod is Pending, running _ensure_warm_pods_sync again creates ZERO extra pods!
                poll_deadline = time.monotonic() + 5.0
                while time.monotonic() < poll_deadline and (
                    "term-warm-failed" not in deleted_pods
                    or len(created_pods_order) < 3
                    or (backend._replenish_task is not None and not backend._replenish_task.done())
                ):
                    await asyncio.sleep(0.02)
                self.assertIn("term-warm-failed", deleted_pods)
                self.assertEqual(len(created_pods_order), 3)
                pod3_name = created_pods_order[2]
                pods_store[pod3_name]["status"] = {"phase": "Pending"}
                extra_created = await asyncio.to_thread(backend._ensure_warm_pods_sync)
                self.assertEqual(extra_created, 0, "Pending owned warm pod must count toward warm_pool_size (no storm)")
                pods_store[pod3_name]["status"] = {
                    "phase": "Running",
                    "podIP": "127.0.0.1",
                    "conditions": [{"type": "Ready", "status": "True"}],
                }

                # Live WS through broker -> proxies over real WS to pod2's per-pod-Secret SessionAgentServer!
                def _exercise_ws(prefix: bytes, suffix: bytes) -> bytes:
                    ws = SyncWebSocketClient.connect(
                        "127.0.0.1", broker.bound_port, f"/ws/sessions/{sid}", headers=alice
                    )
                    try:
                        _wait_for_control(ws, "ready")
                        ws.send_binary(b'echo ' + prefix + b'"_"' + suffix + b"\r")
                        return _wait_for_output(ws, prefix + b"_" + suffix, timeout=6.0)
                    finally:
                        ws.close()

                out_k8s = await asyncio.to_thread(_exercise_ws, b"K8S_SECRET_PROXY", b"OK")
                self.assertIn(b"K8S_SECRET_PROXY_OK", out_k8s)

                # Immutable single-owner latch & nonce replay directly on pod2's session_agent!
                ag2 = live_agents[pod2_name]
                pod2_secret = base64.b64decode(secrets_store[f"{pod2_name}-secret"]["data"]["secret"]).decode("utf-8")

                def _try_agent_connect(hdrs: dict[str, str]) -> str:
                    try:
                        c = SyncWebSocketClient.connect("127.0.0.1", ag2.bound_port, "/pty", headers=hdrs)
                        c.close()
                        return "200"
                    except WebSocketError as exc:
                        return str(exc)

                self.assertIn("401", await asyncio.to_thread(_try_agent_connect, {}))
                ts_now = str(int(time.time()))
                nonce_bob = secrets.token_hex(16)
                sig_bob = compute_agent_signature(pod2_secret, ts_now, nonce_bob, sid, bob_hash)
                self.assertIn(
                    "403",
                    await asyncio.to_thread(
                        _try_agent_connect,
                        {
                            "X-Nexus-Agent-Timestamp": ts_now,
                            "X-Nexus-Agent-Nonce": nonce_bob,
                            "X-Nexus-Agent-Signature": sig_bob,
                            "X-Nexus-Session-Id": sid,
                            "X-Nexus-Owner-Hash": bob_hash,
                        },
                    ),
                )
                nonce_rep = secrets.token_hex(16)
                sig_rep = compute_agent_signature(pod2_secret, ts_now, nonce_rep, sid, alice_hash)
                rep_hdrs = {
                    "X-Nexus-Agent-Timestamp": ts_now,
                    "X-Nexus-Agent-Nonce": nonce_rep,
                    "X-Nexus-Agent-Signature": sig_rep,
                    "X-Nexus-Session-Id": sid,
                    "X-Nexus-Owner-Hash": alice_hash,
                }
                self.assertEqual(await asyncio.to_thread(_try_agent_connect, rep_hdrs), "200")
                self.assertIn("401", await asyncio.to_thread(_try_agent_connect, rep_hdrs))

                # Cross-user pod deletion refused by backend.
                with self.assertRaises(PermissionError):
                    await asyncio.to_thread(backend._delete_owned_pod_sync, pod2_name, bob_hash)

                # M3: If deleting old pod fails during reset, newly claimed pod MUST be cleaned up (no leak!)
                # AND existing live WS client MUST be reattached to previous pod!
                ws_stay = await asyncio.to_thread(
                    SyncWebSocketClient.connect, "127.0.0.1", broker.bound_port, f"/ws/sessions/{sid}", headers=alice
                )
                try:
                    await asyncio.to_thread(_wait_for_control, ws_stay, "ready")
                    fail_delete_for_pod.add(pod2_name)
                    st_fail_r, _, _ = await asyncio.to_thread(
                        _http_req, f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={}
                    )
                    self.assertEqual(st_fail_r, 503)
                    # Newly claimed pod (pod1_name) was rolled back and deleted!
                    self.assertIn(pod1_name, deleted_pods)
                    # Client still alive and reattached to pod2!
                    await asyncio.to_thread(ws_stay.send_binary, b'echo REATTACHED_AFTER"_"FAIL\r')
                    out_reatt = await asyncio.to_thread(_wait_for_output, ws_stay, b"REATTACHED_AFTER_FAIL", 5.0)
                    self.assertIn(b"REATTACHED_AFTER_FAIL", out_reatt)
                finally:
                    fail_delete_for_pod.discard(pod2_name)
                    ws_stay.close()

                # Normal Throwaway Reset succeeds, claims pod3_name, deletes pod2_name + its Secret!
                st_r, _, r_raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={}
                )
                self.assertEqual(st_r, 200)
                reset_resp = json.loads(r_raw)
                self.assertEqual(reset_resp["slot_id"], pod3_name)
                self.assertIn(pod2_name, deleted_pods)
                self.assertIn(f"{pod2_name}-secret", deleted_secrets)

                # M6: `/readyz` returns 200 when K8s API healthy and 503 when K8s API fails!
                st_r_ok, _, _ = await asyncio.to_thread(_http_req, f"{base}/readyz")
                self.assertEqual(st_r_ok, 200)
                fail_readyz = True
                st_r_bad, _, _ = await asyncio.to_thread(_http_req, f"{base}/readyz")
                self.assertEqual(st_r_bad, 503)
                fail_readyz = False

                # R2-H1a: All owned warm pods fail (e.g. activeDeadlineSeconds) -> claim fails 503 ->
                # finally: _schedule_replenish() reaps Failed warm pods and restores healthy pool automatically!
                poll_d2 = time.monotonic() + 5.0
                while time.monotonic() < poll_d2:
                    owned_warm_now = [
                        pn
                        for pn, p in pods_store.items()
                        if pn in backend._owned_pods
                        and p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                    ]
                    if len(owned_warm_now) >= 2:
                        break
                    await asyncio.sleep(0.02)
                self.assertGreaterEqual(len(owned_warm_now), 2)
                failed_batch = list(owned_warm_now)
                for pn in failed_batch:
                    pods_store[pn]["status"] = {"phase": "Failed"}

                st_empty, _, _ = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st_empty, 503)

                # Wait for automatic post-failure replenish to reap Failed warm pods & seed fresh healthy warm pods!
                poll_d3 = time.monotonic() + 5.0
                while time.monotonic() < poll_d3:
                    fresh_ready = [
                        pn
                        for pn, p in pods_store.items()
                        if pn in backend._owned_pods
                        and pn not in failed_batch
                        and p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                        and p["status"].get("phase") == "Running"
                    ]
                    if len(fresh_ready) >= 2 and all(pn in deleted_pods for pn in failed_batch):
                        break
                    await asyncio.sleep(0.02)
                self.assertGreaterEqual(len(fresh_ready), 2, "warm pool must recover automatically after all warm pods fail")
                for pn in failed_batch:
                    self.assertIn(pn, deleted_pods)

                # Claiming now succeeds cleanly!
                st_rec, _, rec_raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st_rec, 201)
                rec_sid = json.loads(rec_raw)["session_id"]

                # R2-H1b: Aged idle warm pod is recycled by reconcile() before activeDeadlineSeconds cliff,
                # and leaked broker-owned claimed pod absent from active_slot_ids is reaped!
                poll_d4 = time.monotonic() + 5.0
                while time.monotonic() < poll_d4:
                    idle_warm = [
                        pn
                        for pn, p in pods_store.items()
                        if pn in backend._owned_pods
                        and p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                    ]
                    if len(idle_warm) >= 2:
                        break
                    await asyncio.sleep(0.02)
                aged_pod = idle_warm[0]
                backend._pod_created_at[aged_pod] = time.time() - (backend.warm_pod_max_age_seconds + 60.0)

                # Simulate a leaked claimed pod (present in K8s + _owned_pods, absent from active_slot_ids)
                leaked_pod = idle_warm[1]
                pods_store[leaked_pod]["metadata"]["labels"][f"{label_prefix}/warm-pool"] = "claimed"
                backend._pod_claimed_at[leaked_pod] = time.time() - 120.0

                active_slots = {s.slot.slot_id for s in broker._sessions.values()}
                await backend.reconcile(active_slots)
                self.assertIn(aged_pod, deleted_pods, "aged idle warm pod must be recycled by reconcile()")
                self.assertIn(leaked_pod, deleted_pods, "leaked claimed pod must be reaped by reconcile()")
                self.assertIn(rec_sid, broker._sessions)

                # R3-M1: Stale snapshot taken BEFORE a live session was claimed (even if now - claimed_at > grace)
                # MUST NOT delete the live claimed pod!
                rec_pod = broker._sessions[rec_sid].slot.slot_id
                snap_before_claim = time.time() - 600.0
                backend._pod_claimed_at[rec_pod] = time.time() - 300.0  # > grace before now, but AFTER snap_before_claim!
                stale_active_without_rec = active_slots - {rec_pod}
                await backend.reconcile(stale_active_without_rec, snapshot_at=snap_before_claim)
                self.assertNotIn(
                    rec_pod,
                    deleted_pods,
                    "reconcile() with a stale snapshot_at before claim must never delete a live session pod (R3-M1)",
                )
                self.assertIn(rec_pod, pods_store)
            finally:
                # H4: Broker shutdown deletes all remaining owned warm & claimed pods + Secrets!
                await broker.shutdown()
                for ag in live_agents.values():
                    await ag.shutdown()

            self.assertEqual(backend._owned_pods, {}, "shutdown must clean up all owned pods")

        asyncio.run(_run_k8s_e2e())

    def test_stalled_ws_client_teardown_destroys_slot_and_lifetime_expiry_closes(self) -> None:
        """R2-H2: Proves a stalled WS peer cannot hang drain()/close(), leak slots on DELETE, or bypass 15m expiry."""

        class _FakeTransport:
            def __init__(self, blocker: asyncio.Event) -> None:
                self.aborted = False
                self._blocker = blocker

            def abort(self) -> None:
                self.aborted = True
                self._blocker.set()

        class _StalledWriter:
            def __init__(self) -> None:
                self._blocker = asyncio.Event()
                self.transport = _FakeTransport(self._blocker)
                self.closed = False

            def write(self, data: bytes) -> None:
                del data

            async def drain(self) -> None:
                await self._blocker.wait()
                if self.transport.aborted:
                    raise ConnectionResetError("transport aborted")

            def close(self) -> None:
                self.closed = True
                self._blocker.set()

            async def wait_closed(self) -> None:
                return None

        async def _run_stalled_tests() -> None:
            # 1. Server & Client WS drain timeout aborts stalled transport without hanging!
            w_srv = _StalledWriter()
            srv_ws = AsyncWebSocketServerConn(asyncio.StreamReader(), w_srv, drain_timeout=0.1, close_timeout=0.1)  # type: ignore[arg-type]
            t0 = time.monotonic()
            await srv_ws.send_binary(b"flood")
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertTrue(srv_ws.closed)
            self.assertTrue(w_srv.transport.aborted)

            w_cli = _StalledWriter()
            cli_ws = AsyncWebSocketClient(asyncio.StreamReader(), w_cli, drain_timeout=0.1, close_timeout=0.1)  # type: ignore[arg-type]
            t1 = time.monotonic()
            await cli_ws.send_binary(b"flood")
            self.assertLess(time.monotonic() - t1, 1.0)
            self.assertTrue(cli_ws.closed)
            self.assertTrue(w_cli.transport.aborted)

            # 2. Stalled drain holding _write_lock is aborted promptly by close() (zero deadlock!).
            w_lock = _StalledWriter()
            lock_ws = AsyncWebSocketServerConn(asyncio.StreamReader(), w_lock, drain_timeout=5.0, close_timeout=0.1)  # type: ignore[arg-type]
            stuck_task = asyncio.create_task(lock_ws.send_binary(b"stuck"))
            await asyncio.sleep(0.03)
            t2 = time.monotonic()
            await lock_ws.close(1000, "teardown")
            await asyncio.wait_for(stuck_task, timeout=1.0)
            self.assertLess(time.monotonic() - t2, 1.0)
            self.assertTrue(lock_ws.closed)
            self.assertTrue(w_lock.transport.aborted)

            # 3. Broker DELETE on session with actively stalled WS client completes promptly AND destroys slot!
            destroyed_slots: list[str] = []

            class _TrackingPtyBackend(LocalPtyBackend):
                async def destroy_slot(self, slot: Any) -> None:
                    destroyed_slots.append(slot.slot_id)
                    await super().destroy_slot(slot)

            backend = _TrackingPtyBackend(warm_pool_size=1)
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=Authenticator(dev_login=False),
                max_ws_lifetime_seconds=1,
                ws_drain_timeout=0.15,
                ws_close_timeout=0.1,
            )
            await broker.start()
            try:
                base = f"http://127.0.0.1:{broker.bound_port}"
                alice = {
                    "X-Forwarded-User": "sub-stalled",
                    "X-Forwarded-Preferred-Username": "alice",
                    "Origin": _origin_for(broker.bound_port),
                }
                st, _, raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st, 201)
                sess_json = json.loads(raw)
                sid = sess_json["session_id"]
                slot_id = sess_json["slot_id"]

                # Attach an actively stalled WS client holding _write_lock inside drain()!
                w_sess = _StalledWriter()
                stalled_ws = AsyncWebSocketServerConn(asyncio.StreamReader(), w_sess, drain_timeout=5.0, close_timeout=0.1)  # type: ignore[arg-type]
                sess_obj = broker._sessions[sid]
                sess_obj.clients["c-stalled"] = ConnectedClient(client_id="c-stalled", kind="browser", ws=stalled_ws)
                flood_task = asyncio.create_task(stalled_ws.send_binary(b"x" * 4096))
                await asyncio.sleep(0.03)

                t3 = time.monotonic()
                st_del, _, _ = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions/{sid}", method="DELETE", headers=alice
                )
                elapsed = time.monotonic() - t3
                await asyncio.wait_for(flood_task, timeout=1.0)
                self.assertEqual(st_del, 200)
                self.assertLess(elapsed, 2.5, "DELETE must not hang on a stalled WS client")
                self.assertTrue(w_sess.transport.aborted)
                self.assertIn(slot_id, destroyed_slots, "destroy_slot MUST run on DELETE even with stalled WS")

                # 4. Lifetime expiry (1s) on a real silent/unreading TCP peer closes & cleans up client cleanly!
                st2, _, raw2 = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st2, 201)
                sid2 = json.loads(raw2)["session_id"]
                ws_silent = await asyncio.to_thread(
                    SyncWebSocketClient.connect, "127.0.0.1", broker.bound_port, f"/ws/sessions/{sid2}", headers=alice
                )
                try:
                    # Trigger heavy PTY output and STOP reading from client socket to induce backpressure!
                    await asyncio.to_thread(ws_silent.send_binary, b"yes 0123456789abcdef0123456789abcdef | head -n 5000\r")
                    deadline = time.monotonic() + 4.0
                    while time.monotonic() < deadline and broker._sessions[sid2].clients:
                        await asyncio.sleep(0.05)
                    self.assertEqual(
                        broker._sessions[sid2].clients,
                        {},
                        "1s lifetime expiry / drain timeout must close stalled client without hanging",
                    )
                finally:
                    ws_silent.close()
            finally:
                await broker.shutdown()

        asyncio.run(_run_stalled_tests())

    def test_local_pty_fallback_and_base_path_routing(self) -> None:
        """Verifies `--backend local-pty` (container fallback without tmux) and `--base-path /terminal`."""
        proc, info = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--warm-pool-size",
                "2",
                "--base-path",
                "/terminal",
                "--workspace-template",
                str(self.template_dir),
            ]
        )
        self.procs.append(proc)
        port = int(info["port"])
        base = f"http://127.0.0.1:{port}/terminal"
        alice = {
            "X-Forwarded-User": "sub-alice-pty",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
            "Origin": _origin_for(port),
        }

        st_ui, _, ui_bytes = _http_req(f"{base}/", headers=alice)
        self.assertEqual(st_ui, 200)
        self.assertIn(b'data-base-path="/terminal"', ui_bytes)

        st_c, _, raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st_c, 201)
        sess = json.loads(raw)
        self.assertEqual(sess["backend"], "local-pty")
        self.assertTrue(sess["warm_hit"])
        self.assertLess(sess["claim_latency_ms"], 2000.0)
        sid = sess["session_id"]

        # Verify attach-token quotes URL safely and strips malicious Host injection.
        st_t, _, t_raw = _http_req(
            f"{base}/api/sessions/{sid}/attach-token",
            method="POST",
            headers={
                "X-Forwarded-User": "sub-alice-pty",
                "X-Forwarded-Preferred-Username": "alice",
                "X-Forwarded-Groups": "developer",
                "Host": "evil.invalid;rm -rf /",
                **XHR_HDR,
            },
            body={},
        )
        self.assertEqual(st_t, 200)
        t_data = json.loads(t_raw)
        self.assertNotIn("rm -rf", t_data["cli_command"])
        self.assertIn(f"127.0.0.1:{port}/terminal", t_data["cli_command"])
        self.assertEqual(t_data["ws_path"], f"/terminal/ws/attach/{sid}")

        # Verify PTY I/O + disconnect/reattach persistence + throwaway reset on local-pty.
        ws1 = SyncWebSocketClient.connect("127.0.0.1", port, f"/terminal/ws/sessions/{sid}", headers=alice)
        _wait_for_control(ws1, "ready")
        ws1.send_binary(b'echo PTY_PERSIST"_"OK > ~/pty.txt && echo PTY_WROTE"_"1\r')
        _wait_for_output(ws1, b"PTY_WROTE_1")
        ws1.close()

        ws2 = SyncWebSocketClient.connect("127.0.0.1", port, f"/terminal/ws/sessions/{sid}", headers=alice)
        try:
            _wait_for_control(ws2, "ready")
            ws2.send_binary(b'cat ~/pty.txt && echo PTY_READ"_"2\r')
            out = _wait_for_output(ws2, b"PTY_READ_2")
            self.assertIn(b"PTY_PERSIST_OK", out)

            st_r, _, r_raw = _http_req(f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={})
            self.assertEqual(st_r, 200)
            rdata = json.loads(r_raw)
            self.assertTrue(rdata["warm_hit"])
            self.assertLess(rdata["reset_latency_ms"], 2000.0)
            _wait_for_control(ws2, "session_reset")
            ws2.send_binary(b'test ! -e ~/pty.txt && echo PTY_WIPED"_"OK\r')
            out_w = _wait_for_output(ws2, b"PTY_WIPED_OK")
            self.assertIn(b"PTY_WIPED_OK", out_w)
        finally:
            ws2.close()

    def test_standalone_containerfile_layout_without_desktop_boots_and_fails_closed(self) -> None:
        """Verifies the standalone `Containerfile` image layout (without `desktop/`) imports, boots,
        runs full PTY sessions & PID-1 zombie helpers, fails closed on every desktop-only feature,
        and never swallows broken `desktop/` submodule/dependency imports."""
        # Parse exact COPY sources from Containerfile so this test can never drift from the image recipe.
        cf_lines = (WORKBENCH_DIR / "Containerfile").read_text(encoding="utf-8").splitlines()
        copied_sources: list[str] = []
        for raw in cf_lines:
            stripped = raw.strip()
            if not stripped.startswith("COPY "):
                continue
            tokens = [tok for tok in stripped.split()[1:] if not tok.startswith("--")]
            self.assertGreaterEqual(len(tokens), 2, f"unexpected COPY line: {stripped!r}")
            copied_sources.extend(tokens[:-1])
        self.assertTrue(copied_sources, "Containerfile must have COPY directives")

        with tempfile.TemporaryDirectory(prefix="standalone-tw-") as tmp:
            dst = Path(tmp) / "standalone"
            dst.mkdir()
            for rel in copied_sources:
                src_path = WORKBENCH_DIR / rel.rstrip("/")
                dst_path = dst / rel.rstrip("/")
                if src_path.is_dir():
                    shutil.copytree(src_path, dst_path)
                else:
                    shutil.copy2(src_path, dst_path)
            self.assertFalse((dst / "desktop").exists())

            script = r"""
from __future__ import annotations

import asyncio
import json
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])

import auth
import backends
import broker
import k8s_backend
import session_agent
import ws_protocol

assert k8s_backend._DESKTOP_AVAILABLE is False
assert session_agent._DESKTOP_AVAILABLE is False
assert broker._DESKTOP_AVAILABLE is False

# 1. Standalone SessionPodConfig & warm-pod manifest build cleanly.
digest_img = "registry.example.invalid/terminal-workbench:0.1.0@sha256:" + ("a" * 64)
pod_cfg = k8s_backend.SessionPodConfig.from_config_dict(
    {
        "namespace": "workbench",
        "sessionPod": {
            "image": digest_img,
            "agentPort": 7682,
            "terminationGracePeriodSeconds": 15,
            "activeDeadlineSeconds": 28800,
        },
    }
)
manifest = k8s_backend.build_warm_pod_manifest(
    pod_name="term-warm-abc123",
    namespace="workbench",
    secret_name="term-warm-abc123-secret",
    pod_config=pod_cfg,
    label_prefix="nexus.workspace",
)
assert manifest["kind"] == "Pod"

# 2. Standalone SessionPodConfig fails closed on desktop-only features.
for bad_cfg in (
    {"sessionPod": {"image": digest_img, "gatewayUrl": "https://gw.example.invalid:8443", "spiffeHelperImage": digest_img}},
    {"sessionPod": {"image": digest_img, "workVolumeMode": "persistent-per-user", "workVolumeSize": "10Gi"}},
    {"sessionPod": {"image": digest_img, "allowedGitHost": "git.example.invalid"}},
):
    try:
        k8s_backend.SessionPodConfig.from_config_dict(bad_cfg)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"standalone SessionPodConfig admitted desktop feature: {bad_cfg}")

# 3. Standalone SessionAgentServer fails closed on desktop-only config and /exec, /9p channels.
sec = secrets.token_hex(32)
for bad_kw in (
    {"codex_mode": "tab"},
    {"gateway_url": "https://gw.example.invalid:8443"},
    {"allowed_git_host": "git.example.invalid"},
):
    try:
        session_agent.SessionAgentServer(host="127.0.0.1", port=0, secret=sec, backend_mode="local-pty", **bad_kw)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"standalone SessionAgentServer admitted desktop kwarg: {bad_kw}")

# 4. Standalone TerminalBroker fails closed on desktop-only config.
pty_check = backends.LocalPtyBackend(warm_pool_size=0)
auth_check = auth.Authenticator(dev_login=True)
for bad_kw in (
    {"desktop_enabled": True},
    {"desktop_work_volume_mode": "persistent-per-user", "max_sessions_per_user": 1},
    {"allowed_git_host": "git.example.invalid"},
    {"tab_gateway_forwarder_url": "http://127.0.0.1:18080"},
    {"desktop_storage_mode": "browser-cache", "desktop_data_class": "normal"},
    {"desktop_codex_mode": "tab"},
):
    try:
        broker.TerminalBroker(host="127.0.0.1", port=0, backend=pty_check, authenticator=auth_check, **bad_kw)
    except RuntimeError:
        pass
    else:
        raise AssertionError(f"standalone TerminalBroker admitted desktop kwarg: {bad_kw}")

# 5. Live standalone SessionAgentServer + TerminalBroker PTY lifecycle & fail-closed routes.
async def _run() -> None:
    session_agent.register_tracked_child(999999)
    session_agent.reap_untracked_zombies()
    session_agent.unregister_tracked_child(999999)

    agent = session_agent.SessionAgentServer(host="127.0.0.1", port=0, secret=sec, backend_mode="local-pty")
    await agent.start()
    try:
        for ch_path in ("/exec", "/9p"):
            r, w = await asyncio.open_connection("127.0.0.1", agent.bound_port)
            w.write(
                (
                    f"GET {ch_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{agent.bound_port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            await w.drain()
            raw = await asyncio.wait_for(r.read(4096), timeout=3.0)
            w.close()
            await w.wait_closed()
            assert raw.startswith(b"HTTP/1.1 404 "), f"{ch_path} expected 404, got {raw[:80]!r}"
    finally:
        await agent.shutdown()

    b_backend = backends.LocalPtyBackend(warm_pool_size=1)
    b_auth = auth.Authenticator(dev_login=False, allowed_roles=("dev",), group_scheme="/{factory}/{stream}/{role}", factory_name="fab", stream_name="st")
    srv = broker.TerminalBroker(
        host="127.0.0.1",
        port=0,
        backend=b_backend,
        authenticator=b_auth,
        base_path="/terminal",
        stream_name="st",
    )
    await srv.start()
    try:
        async def _req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
            r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
            payload = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = [
                f"{method} {path} HTTP/1.1",
                f"Host: 127.0.0.1:{srv.bound_port}",
                f"Origin: http://127.0.0.1:{srv.bound_port}",
                "X-Forwarded-User: alice-sub",
                "X-Forwarded-Groups: /fab/st/dev",
                "Content-Type: application/json",
                f"Content-Length: {len(payload)}",
                "Connection: close",
            ]
            w.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + payload)
            await w.drain()
            raw = await asyncio.wait_for(r.read(), timeout=5.0)
            w.close()
            await w.wait_closed()
            head, _, body_bytes = raw.partition(b"\r\n\r\n")
            status = int(head.splitlines()[0].split()[1])
            return status, json.loads(body_bytes.decode("utf-8"))

        st_h, h_body = await _req("GET", "/healthz")
        assert st_h == 200 and h_body["status"] == "ok"
        st_me, me_body = await _req("GET", "/terminal/api/me")
        assert st_me == 200 and "desktop_enabled" not in me_body["capabilities"]

        st_bad_git, _ = await _req("POST", "/terminal/api/sessions", {"git_author_name": "spoof"})
        assert st_bad_git == 400, f"expected 400 on forbidden git override, got {st_bad_git}"

        st_create, created = await _req("POST", "/terminal/api/sessions", {"title": "standalone"})
        assert st_create == 201, f"expected 201, got {st_create}: {created}"
        sid = created["session_id"]

        st_act, _ = await _req("POST", f"/terminal/api/sessions/{sid}/delegated-actor", {})
        assert st_act == 404, f"expected 404 on delegated-actor in standalone mode, got {st_act}"

        st_rst, _ = await _req("POST", f"/terminal/api/sessions/{sid}/reset", {})
        assert st_rst == 200
        st_del, _ = await _req("DELETE", f"/terminal/api/sessions/{sid}")
        assert st_del == 200
    finally:
        await srv.shutdown()

asyncio.run(_run())
print("STANDALONE_OK")
"""
            res = subprocess.run(
                [sys.executable, "-I", "-c", script, str(dst)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"standalone terminal-workbench failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("STANDALONE_OK", res.stdout)

            # Also verify standalone broker.py CLI starts cleanly and emits broker_ready JSON.
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    str(dst / "broker.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                    "--backend",
                    "local-pty",
                    "--warm-pool-size",
                    "0",
                    "--dev-login",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline()
                if not line:
                    err_txt = proc.stderr.read() if proc.stderr else ""
                    self.fail(f"broker.py exited early: stderr={err_txt}")
                ready = json.loads(line)
                self.assertEqual(ready["event"], "broker_ready")
                self.assertNotIn("desktop_enabled", ready)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

            # 6. Planted packaging regressions when `desktop/` IS present MUST raise ModuleNotFoundError
            #    (never silently swallow missing desktop submodules or transitive dependency errors!).
            broken_dep_dir = Path(tmp) / "broken-dep"
            shutil.copytree(dst, broken_dep_dir)
            (broken_dep_dir / "desktop").mkdir()
            (broken_dep_dir / "desktop" / "__init__.py").write_text("", encoding="utf-8")
            (broken_dep_dir / "desktop" / "gateway_bridge.py").write_text(
                "import nonexistent_cryptography_dep\n", encoding="utf-8"
            )
            (broken_dep_dir / "desktop" / "exec_9p.py").write_text(
                "import nonexistent_cryptography_dep\n", encoding="utf-8"
            )
            (broken_dep_dir / "desktop" / "delegated_actor.py").write_text(
                "import nonexistent_cryptography_dep\n", encoding="utf-8"
            )
            for mod_name in ("k8s_backend", "session_agent", "broker"):
                chk_dep = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        f"import sys; sys.path.insert(0, sys.argv[1]); import {mod_name}",
                        str(broken_dep_dir),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertNotEqual(
                    chk_dep.returncode,
                    0,
                    f"{mod_name} silently swallowed missing transitive dependency inside desktop/",
                )
                self.assertIn("nonexistent_cryptography_dep", chk_dep.stderr)

            missing_submod_dir = Path(tmp) / "missing-submod"
            shutil.copytree(dst, missing_submod_dir)
            shutil.copytree(WORKBENCH_DIR / "desktop", missing_submod_dir / "desktop")
            (missing_submod_dir / "desktop" / "pvc_manager.py").unlink()
            for mod_name in ("k8s_backend", "broker"):
                chk_sub = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        f"import sys; sys.path.insert(0, sys.argv[1]); import {mod_name}",
                        str(missing_submod_dir),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertNotEqual(
                    chk_sub.returncode,
                    0,
                    f"{mod_name} silently swallowed missing desktop.pvc_manager submodule",
                )
                self.assertIn("pvc_manager", chk_sub.stderr)

            # Planted missing broker-only desktop submodule (`desktop/wisp_mux.py`) exercises
            # broker.py's own desktop guard directly (session_agent and k8s_backend do not import it).
            missing_wisp_dir = Path(tmp) / "missing-wisp"
            shutil.copytree(dst, missing_wisp_dir)
            shutil.copytree(WORKBENCH_DIR / "desktop", missing_wisp_dir / "desktop")
            (missing_wisp_dir / "desktop" / "wisp_mux.py").unlink()
            chk_wisp = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); import broker",
                    str(missing_wisp_dir),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(
                chk_wisp.returncode,
                0,
                "broker silently swallowed missing desktop.wisp_mux submodule",
            )
            self.assertIn("wisp_mux", chk_wisp.stderr)

    def test_terminal_js_resize_preserves_lines_and_hidden_fit_is_noop(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "node is required to unit-test terminal.js")
        assert node_bin is not None
        terminal_js = WORKBENCH_DIR / "ui" / "terminal.js"
        harness_js = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(process.argv[1], "utf8");
const makeEl = (tag) => ({
  tagName: String(tag || "DIV").toUpperCase(),
  className: "",
  style: {},
  textContent: "",
  isConnected: true,
  children: [],
  classList: { add() {}, remove() {}, toggle() {} },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { const idx = this.children.indexOf(c); if (idx >= 0) this.children.splice(idx, 1); return c; },
  replaceChildren(...args) { this.children = args; },
  setAttribute() {},
  addEventListener() {},
  getBoundingClientRect() { return { width: 80, height: 18 }; },
  remove() {},
});
const fakeDoc = {
  createElement: (tag) => makeEl(tag),
  createDocumentFragment: () => makeEl("FRAGMENT"),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
};
const sandbox = {
  window: {},
  document: fakeDoc,
  navigator: {},
  requestAnimationFrame: () => 0,
  cancelAnimationFrame: () => {},
  getComputedStyle: () => ({ display: "block", visibility: "visible", paddingLeft: "4", paddingRight: "4", paddingTop: "4", paddingBottom: "4" }),
  TextDecoder,
  TextEncoder,
  console,
};
sandbox.window = sandbox;
vm.runInNewContext(src, sandbox);

const container = {
  isConnected: true,
  clientWidth: 848,
  clientHeight: 548,
  style: {},
  className: "",
  textContent: "",
  children: [],
  getClientRects() { return [{ width: this.clientWidth, height: this.clientHeight }]; },
  appendChild(el) { this.children.push(el); return el; },
  removeChild(el) { const idx = this.children.indexOf(el); if (idx >= 0) this.children.splice(idx, 1); return el; },
  addEventListener() {},
  setAttribute() {},
  focus() {},
  scrollTop: 0,
  scrollHeight: 0,
};

const term = new sandbox.window.NexusTerminalEmulator(container, { cols: 105, rows: 30, onResize: () => {} });
const line1 = "/tmp/sandbox/slot-69-full-path-must-never-clip-at-col-20";
const line2 = "/bin/sh: sample-tool-command: not found (full line preserved)";
term.writeText("PROMPT> " + line1 + "\r\n");
term.writeText(line2 + "\r\n");
for (let i = 0; i < 35; i += 1) {
  term.writeText("SCROLLBACK_ROW_" + String(i).padStart(2, "0") + "_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789\r\n");
}

const rowText = (row) => row.map((c) => c.ch).join("").trimEnd();

// 1. Hidden pane (display:none -> 0x0 / empty rects) MUST make fit() a complete no-op!
const beforeCols = term.cols;
const beforeRows = term.rows;
assert.ok(beforeCols >= 80, "expected wide initial cols, got " + beforeCols);
container.clientWidth = 0;
container.clientHeight = 0;
container.getClientRects = () => [];
term.fit();
assert.strictEqual(term.cols, beforeCols, "hidden fit must not shrink cols to 20");
assert.strictEqual(term.rows, beforeRows, "hidden fit must not shrink rows");

// 2. Explicit narrow -> wide resize (105x30 -> 20x10 -> 149x30) MUST preserve every character without clipping!
term.resize(20, 10);
assert.strictEqual(term.cols, 20);
assert.strictEqual(term.rows, 10);
term.resize(149, 30);
assert.strictEqual(term.cols, 149);
assert.strictEqual(term.rows, 30);

const allLines = [...term.state.scrollback, ...term.state.grid].map(rowText);
assert.ok(allLines.some((l) => l.includes(line1)), "line1 was horizontally clipped across resize: " + JSON.stringify(allLines.slice(0, 8)));
assert.ok(allLines.some((l) => l.includes(line2)), "line2 was horizontally clipped across resize");
assert.ok(allLines.some((l) => l.includes("SCROLLBACK_ROW_34_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789")), "recent row was clipped or dropped");

// 3. CSI 2J clears full stored width even past current cols AND growing after clear MUST NOT resurrect scrollback (H2).
term.resize(30, 10);
term.writeText("\x1b[2J\x1b[H");
term.resize(149, 25);
const screenAfterClear = term.state.grid.map(rowText).filter(Boolean);
assert.strictEqual(screenAfterClear.length, 0, "CSI 2J + grow must not resurrect scrollback: " + JSON.stringify(screenAfterClear));

// Also verify clear + new prompt on row 0 followed by grow keeps blank tail without resurrecting scrollback.
term.resize(80, 10);
term.writeText("\x1b[2J\x1b[H$ ready");
term.resize(80, 20);
const linesAfterPromptClearGrow = term.state.grid.map(rowText).filter(Boolean);
assert.strictEqual(JSON.stringify(linesAfterPromptClearGrow), JSON.stringify(["$ ready"]), "clear + prompt + grow must not resurrect scrollback");

// 4. ?1049h -> grow -> ?1049l (and shrink) MUST shift mainState.savedCy by net scrollback delta (H2).
const termAlt = new sandbox.window.NexusTerminalEmulator(container, { onResize: () => {} });
termAlt.resize(80, 10);
for (let i = 0; i < 15; i += 1) {
  termAlt.writeText("HIST_" + String(i).padStart(2, "0") + "\r\n");
}
termAlt.writeText("PROMPT_LINE> ");
assert.strictEqual(termAlt.state.cy, 9, "prompt should sit on bottom row 9");
assert.ok(termAlt.mainState.scrollback.length >= 6);
termAlt.writeText("\x1b[?1049h");
assert.strictEqual(termAlt.usingAlt, true);
termAlt.resize(80, 14); // pulls 4 rows from scrollback -> prompt row moves from 9 to 13!
termAlt.writeText("\x1b[?1049l");
assert.strictEqual(termAlt.usingAlt, false);
assert.strictEqual(termAlt.state.cy, 13, "savedCy must track +4 scrollback shift across ?1049h->grow->?1049l");
assert.strictEqual(rowText(termAlt.state.grid[termAlt.state.cy]), "PROMPT_LINE>", "cursor must land back on prompt row");
termAlt.writeText("after-vim");
assert.strictEqual(rowText(termAlt.state.grid[13]), "PROMPT_LINE> after-vim");

// Also verify ?1049h -> shrink -> ?1049l shifts savedCy upward cleanly.
termAlt.writeText("\x1b[?1049h");
termAlt.resize(80, 8);
termAlt.writeText("\x1b[?1049l");
assert.strictEqual(termAlt.state.cy, 7);
assert.strictEqual(rowText(termAlt.state.grid[7]), "PROMPT_LINE> after-vim");

// 5. CSI P (DCH) and CSI @ (ICH) on a retained wide row MUST clamp to cols and never pull hidden wide text into view (H2).
const termEdit = new sandbox.window.NexusTerminalEmulator(container, { onResize: () => {} });
termEdit.resize(60, 6);
termEdit.writeText("0123456789abcdefghijSECRET_HIDDEN_TAIL_XYZ");
termEdit.resize(20, 6);
assert.ok(termEdit.state.grid[0].length > 20, "wide row should be retained before active edit");
termEdit.writeText("\x1b[1;6H\x1b[3P"); // delete 3 chars at col 5 (0-based)
const afterDch = rowText(termEdit.state.grid[0]);
assert.strictEqual(afterDch, "0123489abcdefghij", "CSI P must not pull SECRET_HIDDEN_TAIL_XYZ into visible cols: " + afterDch);
assert.ok(!afterDch.includes("SECRET"), "hidden wide tail leaked on CSI P");

termEdit.resize(60, 6);
termEdit.writeText("\x1b[2;1HABCDEFGHIJKLMNOPQRSTSECRET_TAIL_2");
termEdit.resize(20, 6);
termEdit.writeText("\x1b[2;5H\x1b[2@"); // insert 2 spaces at col 4 (0-based)
const afterIch = rowText(termEdit.state.grid[1]);
assert.strictEqual(afterIch, "ABCD  EFGHIJKLMNOPQR", "CSI @ must clamp active row cleanly to cols: " + afterIch);
assert.ok(!afterIch.includes("SECRET"), "hidden wide tail leaked on CSI @");
console.log("OK");
"""
        res = subprocess.run([node_bin, "-e", harness_js, str(terminal_js)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertEqual(res.stdout.strip(), "OK")

    def test_nexus_attach_proxy_and_connect_to_tunnel_unit_and_live_e2e(self) -> None:
        import ssl
        import threading
        from ws_protocol import compute_accept_key, parse_connect_to, parse_http_proxy_url, validate_ws_upgrade_headers

        # 1. Unit parser checks (positive + fail-closed negative, including trailing-dot FQDNs & strict IPv6 — L2).
        self.assertEqual(parse_connect_to("127.0.0.1:8443"), ("127.0.0.1", 8443))
        self.assertEqual(parse_connect_to("[::1]:9443"), ("::1", 9443))
        self.assertEqual(parse_connect_to("[2001:db8::1]:443"), ("2001:db8::1", 443))
        self.assertEqual(parse_connect_to("stream.apps.example.invalid.:443"), ("stream.apps.example.invalid.", 443))
        self.assertEqual(parse_http_proxy_url("http://127.0.0.1:8888"), ("127.0.0.1", 8888, None))
        self.assertEqual(parse_http_proxy_url("http://proxy.example.invalid.:3128"), ("proxy.example.invalid.", 3128, None))
        px_h, px_p, px_auth = parse_http_proxy_url("http://alice:s3cr3t@127.0.0.1:8888")
        self.assertEqual((px_h, px_p), ("127.0.0.1", 8888))
        self.assertEqual(px_auth, "Basic " + base64.b64encode(b"alice:s3cr3t").decode("ascii"))
        for bad_ct in (
            "",
            "localhost",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            "bad host:443",
            "host\r\n:443",
            ".:443",
            "..:443",
            "-bad.example.invalid:443",
            "[:::]:443",
            "[2001:db8::1%eth0]:443",
        ):
            with self.assertRaises((ValueError, WebSocketError), msg=f"parse_connect_to unexpectedly admitted {bad_ct!r}"):
                parse_connect_to(bad_ct)
        for bad_px in (
            "",
            "https://127.0.0.1:8888",
            "socks5://127.0.0.1:1080",
            "http://127.0.0.1:8888/path",
            "http://127.0.0.1:8888?q=1",
            "http://127.0.0.1:8888#f",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8888\r\nX-Inject: 1",
        ):
            with self.assertRaises((ValueError, WebSocketError)):
                parse_http_proxy_url(bad_px)
        with self.assertRaises((ValueError, WebSocketError)):
            SyncWebSocketClient.connect(
                "127.0.0.1", 7681, "/ws/attach/test", proxy="http://127.0.0.1:8888", connect_to="127.0.0.1:8443"
            )

        # 2. Live loopback HTTP CONNECT proxy forwarding `nexus-attach --proxy` into live `broker.py`!
        proc, info = _spawn_broker_subprocess(
            ["--backend", "local-pty", "--allow-unverified-local-headers", "--warm-pool-size", "1"]
        )
        self.procs.append(proc)
        broker_port = int(info["port"])
        base = f"http://127.0.0.1:{broker_port}"
        alice = {"X-Forwarded-User": "sub-proxy", "X-Forwarded-Preferred-Username": "alice", "Origin": _origin_for(broker_port)}
        st, _, raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={"name": "Proxy Session"})
        self.assertEqual(st, 201)
        sid = json.loads(raw)["session_id"]

        st_tok, _, tok_raw = _http_req(
            f"{base}/api/sessions/{sid}/attach-token", method="POST", headers=alice, body={}
        )
        self.assertEqual(st_tok, 200)
        tok_doc = json.loads(tok_raw)
        token = tok_doc["token"]
        self.assertIn("--proxy", tok_doc.get("cli_proxy_command", ""))
        self.assertIn("--connect-to", tok_doc.get("cli_connect_to_command", ""))
        self.assertTrue(str(tok_doc.get("cli_command", "")).startswith("nexus-attach "), tok_doc.get("cli_command"))
        self.assertNotIn("./tools/terminal-workbench/nexus-attach", str(tok_doc.get("cli_env_command", "")))

        proxy_log: list[tuple[str, str]] = []
        proxy_deny: dict[str, Any] = {"status": None, "ok_code": 200}
        proxy_stop = threading.Event()
        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy_sock.bind(("127.0.0.1", 0))
        proxy_sock.listen(8)
        proxy_sock.settimeout(0.2)
        proxy_port = int(proxy_sock.getsockname()[1])

        def _relay(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    chunk = src.recv(16384)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def _handle_proxy_client(conn: socket.socket) -> None:
            up: socket.socket | None = None
            try:
                conn.settimeout(5.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                head_end = buf.index(b"\r\n\r\n")
                head_lines = bytes(buf[:head_end]).decode("iso-8859-1").split("\r\n")
                req_line = head_lines[0]
                hdrs = {}
                for line in head_lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                proxy_log.append((req_line, hdrs.get("proxy-authorization", "")))
                if proxy_deny["status"] is not None:
                    conn.sendall(f"HTTP/1.1 {proxy_deny['status']} Denied\r\nContent-Length: 0\r\n\r\n".encode("ascii"))
                    return
                parts = req_line.split(" ")
                target_host, target_port_str = parts[1].rsplit(":", 1)
                up = socket.create_connection((target_host, int(target_port_str)), timeout=5.0)
                ok_code = int(proxy_deny.get("ok_code", 200))
                conn.sendall(f"HTTP/1.1 {ok_code} Connection Established\r\n\r\n".encode("ascii"))
                rem = bytes(buf[head_end + 4 :])
                if rem:
                    up.sendall(rem)
                conn.settimeout(None)
                up.settimeout(None)
                t1 = threading.Thread(target=_relay, args=(conn, up), daemon=True)
                t2 = threading.Thread(target=_relay, args=(up, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=8.0)
                t2.join(timeout=8.0)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
                if up is not None:
                    try:
                        up.close()
                    except OSError:
                        pass

        def _proxy_loop() -> None:
            while not proxy_stop.is_set():
                try:
                    c, _ = proxy_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle_proxy_client, args=(c,), daemon=True).start()

        proxy_thread = threading.Thread(target=_proxy_loop, daemon=True)
        proxy_thread.start()
        cli_proc: subprocess.Popen[bytes] | None = None
        try:
            cli_env = dict(os.environ, NEXUS_ATTACH_TOKEN=token)
            cli_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(WORKBENCH_DIR / "nexus-attach"),
                    "--url",
                    base,
                    "--session",
                    sid,
                    "--token-env",
                    "NEXUS_ATTACH_TOKEN",
                    "--proxy",
                    f"http://proxyuser:proxypass@127.0.0.1:{proxy_port}",
                    "--cols",
                    "88",
                    "--rows",
                    "24",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=cli_env,
            )
            self.procs.append(cli_proc)
            assert cli_proc.stdin is not None and cli_proc.stdout is not None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not proxy_log:
                time.sleep(0.05)
            self.assertTrue(proxy_log, "expected HTTP CONNECT through local proxy")
            self.assertIn(f"CONNECT 127.0.0.1:{broker_port}", proxy_log[0][0])
            self.assertTrue(proxy_log[0][1].startswith("Basic "))

            cli_proc.stdin.write(b'echo PROXY_TUNNEL"_"OK\r')
            cli_proc.stdin.flush()
            os.set_blocking(cli_proc.stdout.fileno(), False)
            out_buf = bytearray()
            out_deadline = time.monotonic() + 5.0
            while time.monotonic() < out_deadline and b"PROXY_TUNNEL_OK" not in out_buf:
                try:
                    chunk = os.read(cli_proc.stdout.fileno(), 8192)
                    if chunk:
                        out_buf.extend(chunk)
                except BlockingIOError:
                    time.sleep(0.03)
            self.assertIn(b"PROXY_TUNNEL_OK", bytes(out_buf))

            # Any HTTP 2xx on CONNECT (e.g. 204 per RFC 9110 §9.3.6) MUST succeed (L2).
            st_tok2, _, tok_raw2 = _http_req(
                f"{base}/api/sessions/{sid}/attach-token", method="POST", headers=alice, body={}
            )
            self.assertEqual(st_tok2, 200)
            token2 = json.loads(tok_raw2)["token"]
            proxy_deny["ok_code"] = 204
            ws_204 = SyncWebSocketClient.connect(
                "127.0.0.1",
                broker_port,
                f"/ws/attach/{sid}",
                headers={"X-Nexus-Attach-Token": token2},
                proxy=f"http://127.0.0.1:{proxy_port}",
            )
            ws_204.close()
            proxy_deny["ok_code"] = 200

            # Non-2xx proxy response MUST fail closed!
            proxy_deny["status"] = 407
            with self.assertRaises(WebSocketError) as ctx_407:
                SyncWebSocketClient.connect(
                    "127.0.0.1", broker_port, f"/ws/attach/{sid}", proxy=f"http://127.0.0.1:{proxy_port}"
                )
            self.assertIn("407", str(ctx_407.exception))
        finally:
            if cli_proc is not None:
                _stop_proc(cli_proc)
            proxy_stop.set()
            proxy_sock.close()
            proxy_thread.join(timeout=2.0)

        # 3. Live loopback TLS server proving `--connect-to` preserves TLS SNI `server_hostname` & `Host:` header!
        openssl_bin = shutil.which("openssl")
        self.assertIsNotNone(openssl_bin, "openssl is required for --connect-to TLS SNI test")
        assert openssl_bin is not None
        with tempfile.TemporaryDirectory(prefix="nexus-connect-to-tls-") as td:
            cert_path = Path(td) / "server.pem"
            key_path = Path(td) / "server.key"
            subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=stream.apps.example.invalid",
                    "-addext",
                    "subjectAltName=DNS:stream.apps.example.invalid",
                ],
                capture_output=True,
                check=True,
                timeout=15,
            )
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            observed: dict[str, Any] = {}

            def _sni_cb(_sock: ssl.SSLSocket, server_name: str | None, _ctx: ssl.SSLContext) -> None:
                observed["sni"] = server_name

            srv_ctx.sni_callback = _sni_cb
            tls_listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tls_listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tls_listen.bind(("127.0.0.1", 0))
            tls_listen.listen(4)
            tls_port = int(tls_listen.getsockname()[1])
            tls_stop = threading.Event()
            tls_listen.settimeout(0.2)

            def _tls_srv_loop() -> None:
                while not tls_stop.is_set():
                    try:
                        raw_c, _ = tls_listen.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        tls_c = srv_ctx.wrap_socket(raw_c, server_side=True)
                    except ssl.SSLError:
                        raw_c.close()
                        continue
                    try:
                        buf = bytearray()
                        while b"\r\n\r\n" not in buf:
                            d = tls_c.recv(4096)
                            if not d:
                                break
                            buf.extend(d)
                        lines = bytes(buf).decode("iso-8859-1").split("\r\n")
                        hdrs = {}
                        for ln in lines[1:]:
                            if ":" in ln:
                                k, v = ln.split(":", 1)
                                hdrs[k.strip()] = v.strip()
                        observed["host"] = hdrs.get("Host") or hdrs.get("host")
                        key = validate_ws_upgrade_headers(hdrs)
                        tls_c.sendall(
                            (
                                "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                f"Sec-WebSocket-Accept: {compute_accept_key(key)}\r\n\r\n"
                            ).encode("ascii")
                        )
                        tls_c.sendall(encode_frame(OP_TEXT, json.dumps({"type": "ready", "sni": observed.get("sni")}).encode("utf-8")))
                        time.sleep(0.1)
                    finally:
                        try:
                            tls_c.close()
                        except OSError:
                            pass

            tls_thread = threading.Thread(target=_tls_srv_loop, daemon=True)
            tls_thread.start()
            try:
                ws_tls = SyncWebSocketClient.connect(
                    "stream.apps.example.invalid",
                    443,
                    "/terminal/ws/attach/tui-test01",
                    use_tls=True,
                    ca_file=str(cert_path),
                    connect_to=f"127.0.0.1:{tls_port}",
                )
                try:
                    ws_msg = ws_tls.recv(timeout=3.0)
                    self.assertEqual(ws_msg.opcode, OP_TEXT)
                    msg = json.loads(ws_msg.payload.decode("utf-8"))
                    self.assertEqual(msg["type"], "ready")
                    self.assertEqual(observed.get("sni"), "stream.apps.example.invalid")
                    self.assertEqual(observed.get("host"), "stream.apps.example.invalid")
                finally:
                    ws_tls.close()

                # Wrong target hostname MUST fail certificate verification even with --connect-to!
                with self.assertRaises((ssl.SSLError, WebSocketError)):
                    SyncWebSocketClient.connect(
                        "wrong-host.apps.example.invalid",
                        443,
                        "/terminal/ws/attach/tui-test01",
                        use_tls=True,
                        ca_file=str(cert_path),
                        connect_to=f"127.0.0.1:{tls_port}",
                    )
            finally:
                tls_stop.set()
                tls_listen.close()
                tls_thread.join(timeout=2.0)

    def test_shared_work_dir_default_cwd_and_connect_url_api_me(self) -> None:
        # 1. Verify SessionAgentServer starts PTY shells directly in writable `work_dir` (`/work`),
        #    creates ~/workspace -> work_dir symlink, shares files written into work_dir without `cd`,
        #    exports OPENAI_BASE_URL strictly when loopback gateway `/healthz` is reachable (M6),
        #    and preserves only safe `--max-old-space-size=...` NODE_OPTIONS (L4).
        from backends import _sanitized_sandbox_env
        from broker import _validate_connect_url
        from desktop.exec_9p import build_exec_env

        old_node_opts = os.environ.get("NODE_OPTIONS")
        try:
            os.environ["NODE_OPTIONS"] = "--max-old-space-size=1024"
            with tempfile.TemporaryDirectory(prefix="nexus-l4-env-") as env_td:
                ep = Path(env_td)
                s_env = _sanitized_sandbox_env("slot-l4", ep / "h", ep / "t", ep / "w")
                e_env = build_exec_env(ep / "w", "slot-l4", home_dir=ep / "h", tmp_dir=ep / "t")
                self.assertEqual(s_env.get("NODE_OPTIONS"), "--max-old-space-size=1024")
                self.assertEqual(e_env.get("NODE_OPTIONS"), "--max-old-space-size=1024")
                self.assertEqual(s_env.get("PI_CODING_AGENT_DIR"), str(ep / "h" / ".pi"))
                self.assertEqual(e_env.get("PI_CODING_AGENT_DIR"), str((ep / "h").resolve() / ".pi"))
                self.assertEqual(s_env.get("CODEX_HOME"), str(ep / "h" / ".codex"))
                self.assertEqual(e_env.get("CODEX_HOME"), str((ep / "h").resolve() / ".codex"))
                self.assertEqual(e_env.get("COLORTERM"), "truecolor")
            os.environ["NODE_OPTIONS"] = "--require=/tmp/evil.js"
            with tempfile.TemporaryDirectory(prefix="nexus-l4-bad-") as env_td:
                ep = Path(env_td)
                self.assertNotIn("NODE_OPTIONS", _sanitized_sandbox_env("slot-l4", ep / "h", ep / "t", ep / "w"))
                self.assertNotIn("NODE_OPTIONS", build_exec_env(ep / "w", "slot-l4", home_dir=ep / "h", tmp_dir=ep / "t"))
        finally:
            if old_node_opts is None:
                os.environ.pop("NODE_OPTIONS", None)
            else:
                os.environ["NODE_OPTIONS"] = old_node_opts

        async def _verify_agent_work_dir() -> None:
            # Start a tiny loopback /healthz responder to verify M6 reachability gating.
            async def _gw_healthz(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    await writer.drain()
                except Exception:
                    pass
                finally:
                    writer.close()

            gw_srv = await asyncio.start_server(_gw_healthz, "127.0.0.1", 0)
            gw_port = int((gw_srv.sockets or [])[0].getsockname()[1])
            # Pick a closed loopback port for the negative reachability check.
            closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            closed_sock.bind(("127.0.0.1", 0))
            closed_port = int(closed_sock.getsockname()[1])
            closed_sock.close()

            try:
                with tempfile.TemporaryDirectory(prefix="nexus-shared-work-") as td:
                    work_dir = Path(td) / "work"
                    work_dir.mkdir(mode=0o755)
                    (work_dir / "shared-proof.txt").write_text("FROM_DESKTOP_POD_SHELL_9P\n", encoding="utf-8")
                    secret_file = Path(td) / "agent-secret"
                    secret_val = secrets.token_hex(32)
                    secret_file.write_text(secret_val, encoding="utf-8")
                    os.chmod(secret_file, 0o600)

                    agent = SessionAgentServer(
                        host="127.0.0.1",
                        port=0,
                        secret_file=secret_file,
                        backend_mode="local-pty",
                        work_dir=work_dir,
                        gateway_url=f"http://127.0.0.1:{gw_port}",
                        gateway_loopback_port=gw_port,
                        route_tier="hosted",
                        codex_mode="pod",
                    )
                    await agent.start()
                    port = agent.bound_port
                    try:
                        sid_work = "tui-workcwd01"
                        owner_hash = "aabbccddeeff"
                        ts = str(int(time.time()))
                        nonce = secrets.token_hex(12)
                        sig = compute_agent_signature(secret_val, ts, nonce, sid_work, owner_hash, channel="pty")
                        hdrs = {
                            "X-Nexus-Agent-Timestamp": ts,
                            "X-Nexus-Agent-Nonce": nonce,
                            "X-Nexus-Agent-Signature": sig,
                            "X-Nexus-Session-Id": sid_work,
                            "X-Nexus-Owner-Hash": owner_hash,
                        }
                        ws = await AsyncWebSocketClient.connect("127.0.0.1", port, "/pty", headers=hdrs)
                        try:
                            await ws.send_binary(
                                b'printf "CWD=%s\\n" "$(pwd -P)"; '
                                b'printf "FILE=%s\\n" "$(cat shared-proof.txt)"; '
                                b'printf "LINK=%s\\n" "$(readlink "$HOME/workspace" || true)"; '
                                b'printf "GW=%s\\n" "${OPENAI_BASE_URL:-}"; '
                                b'echo WORK_CWD"_"DONE\r'
                            )
                            out = bytearray()
                            deadline = time.monotonic() + 6.0
                            while time.monotonic() < deadline and b"WORK_CWD_DONE" not in out:
                                frame = await asyncio.wait_for(ws.recv(), timeout=2.0)
                                if frame.opcode == OP_BINARY:
                                    out.extend(frame.payload)
                            text = out.decode("utf-8", errors="replace")
                            self.assertIn(f"CWD={work_dir.resolve()}", text)
                            self.assertIn("FILE=FROM_DESKTOP_POD_SHELL_9P", text)
                            self.assertIn(f"LINK={work_dir.resolve()}", text)
                            self.assertIn(f"GW=http://127.0.0.1:{gw_port}/v1/hosted", text)
                        finally:
                            await ws.close()
                    finally:
                        await agent.shutdown()

                    # Negative M6 check: when loopback forwarder is NOT reachable, OPENAI_BASE_URL MUST NOT be exported.
                    agent_down = SessionAgentServer(
                        host="127.0.0.1",
                        port=0,
                        secret_file=secret_file,
                        backend_mode="local-pty",
                        work_dir=work_dir,
                        gateway_url=f"http://127.0.0.1:{closed_port}",
                        gateway_loopback_port=closed_port,
                        route_tier="hosted",
                        codex_mode="pod",
                    )
                    await agent_down.start()
                    try:
                        sid_down = "tui-gwdown01"
                        ts2 = str(int(time.time()))
                        nonce2 = secrets.token_hex(12)
                        sig2 = compute_agent_signature(secret_val, ts2, nonce2, sid_down, "aabbccddeeff", channel="pty")
                        ws2 = await AsyncWebSocketClient.connect(
                            "127.0.0.1",
                            agent_down.bound_port,
                            "/pty",
                            headers={
                                "X-Nexus-Agent-Timestamp": ts2,
                                "X-Nexus-Agent-Nonce": nonce2,
                                "X-Nexus-Agent-Signature": sig2,
                                "X-Nexus-Session-Id": sid_down,
                                "X-Nexus-Owner-Hash": "aabbccddeeff",
                            },
                        )
                        try:
                            await ws2.send_binary(b'printf "GW_DOWN=<%s>\\n" "${OPENAI_BASE_URL:-}"; echo GW_DOWN"_"DONE\r')
                            out2 = bytearray()
                            deadline2 = time.monotonic() + 6.0
                            while time.monotonic() < deadline2 and b"GW_DOWN_DONE" not in out2:
                                frame2 = await asyncio.wait_for(ws2.recv(), timeout=2.0)
                                if frame2.opcode == OP_BINARY:
                                    out2.extend(frame2.payload)
                            self.assertIn("GW_DOWN=<>", out2.decode("utf-8", errors="replace"))
                        finally:
                            await ws2.close()
                    finally:
                        await agent_down.shutdown()
            finally:
                gw_srv.close()
                await gw_srv.wait_closed()

        asyncio.run(_verify_agent_work_dir())

        # 2. Verify M7 `_validate_connect_url` parity (negative + positive relative `/connect/`) and JS `isSafeConnectUrl`.
        self.assertEqual(_validate_connect_url("/connect/"), "/connect/")
        self.assertEqual(_validate_connect_url("https://connect.example.invalid/"), "https://connect.example.invalid/")
        for bad_cu in (
            "//evil.com",
            "/\t/x",
            "/connect/../secret",
            "https://-/",
            "https://../",
            "https://connect.example.invalid/?q=1",
            "https://connect.example.invalid/#frag",
            "https://connect.example.invalid/../x",
            "https://user:pass@connect.example.invalid/",
            "javascript:alert(1)",
        ):
            with self.assertRaises(ValueError, msg=f"_validate_connect_url unexpectedly admitted {bad_cu!r}"):
                _validate_connect_url(bad_cu)

        node_bin = shutil.which("node")
        if node_bin:
            js_check = r"""
const fs = require("fs");
const assert = require("assert");
for (const fp of process.argv.slice(1)) {
  const src = fs.readFileSync(fp, "utf8");
  const m = src.match(/function isSafeConnectUrl\([\s\S]*?\n  \}/);
  assert.ok(m, "isSafeConnectUrl not found in " + fp);
  const fn = new Function(m[0] + "\nreturn isSafeConnectUrl;")();
  assert.strictEqual(fn("/connect/"), true, fp + " /connect/");
  assert.strictEqual(fn("https://connect.example.invalid/"), true, fp + " https");
  for (const bad of ["//evil.com", "/\t/x", "/a/../b", "https://connect.example.invalid/a/../b", "https://-/", "https://../", "https://connect.example.invalid/?q=1", "https://connect.example.invalid/#f", "javascript:alert(1)"]) {
    assert.strictEqual(fn(bad), false, fp + " admitted " + JSON.stringify(bad));
  }
}
console.log("JS_CONNECT_URL_OK");
"""
            js_res = subprocess.run(
                [node_bin, "-e", js_check, str(WORKBENCH_DIR / "ui" / "app.js"), str(WORKBENCH_DIR / "desktop" / "ui" / "desktop.js")],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(js_res.returncode, 0, js_res.stderr)
            self.assertEqual(js_res.stdout.strip(), "JS_CONNECT_URL_OK")

        # 3. Verify broker.py `--connect-url` validation (negative + positive relative `/connect/`), `/api/me` exposure, and `/terminal/` UI invariants.
        bad_broker = subprocess.run(
            [
                sys.executable,
                str(WORKBENCH_DIR / "broker.py"),
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--connect-url",
                "javascript:alert(1)",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(bad_broker.returncode, 0, "broker must refuse non-http(s) --connect-url")

        proc_rel, info_rel = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--warm-pool-size",
                "1",
                "--connect-url",
                "/connect/",
            ]
        )
        self.procs.append(proc_rel)
        rel_port = int(info_rel["port"])
        st_rel, _, rel_raw = _http_req(
            f"http://127.0.0.1:{rel_port}/api/me",
            headers={"X-Forwarded-User": "sub-rel", "X-Forwarded-Preferred-Username": "alice", "Origin": _origin_for(rel_port)},
        )
        self.assertEqual(st_rel, 200)
        self.assertEqual(json.loads(rel_raw).get("connect_url"), "/connect/")

        proc, info = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
                "--allow-unverified-local-headers",
                "--warm-pool-size",
                "1",
                "--factory-name",
                "kestrel",
                "--stream-name",
                "demo-stream",
                "--connect-url",
                "https://connect.example.invalid/",
            ]
        )
        self.procs.append(proc)
        port = int(info["port"])
        base = f"http://127.0.0.1:{port}"
        alice = {"X-Forwarded-User": "sub-ux5", "X-Forwarded-Preferred-Username": "alice", "Origin": _origin_for(port)}
        st_me, _, me_raw = _http_req(f"{base}/api/me", headers=alice)
        self.assertEqual(st_me, 200)
        me_doc = json.loads(me_raw)
        self.assertEqual(me_doc.get("connect_url"), "https://connect.example.invalid/")
        self.assertEqual(me_doc.get("factory_name"), "kestrel")

        st_html, _, html_raw = _http_req(f"{base}/", headers=alice)
        self.assertEqual(st_html, 200)
        html_text = html_raw.decode("utf-8")
        self.assertIn('id="nexus-sidebar"', html_text)
        self.assertIn('id="btn-copy-session-id"', html_text)
        self.assertIn('id="active-session-id"', html_text)
        self.assertIn('id="terminal-identity-pop"', html_text)
        self.assertIn('popover="auto"', html_text)
        self.assertIn('<section class="cli-pane" id="cli-pane"', html_text)
        self.assertNotIn('class="cli-pane hidden"', html_text)


if __name__ == "__main__":
    unittest.main()
