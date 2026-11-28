#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Comprehensive end-to-end tests for Terminal Broker, warm-pool <200ms throwaway reset,
multi-user isolation, tmux disconnect/reattach persistence, nexus-attach CLI, session_agent HMAC
latch, and KubernetesWarmPoolBackend optimistic pod claiming + live WS PTY proxying.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator, compute_owner_sub_hash, validate_dev_login_bind  # noqa: E402
from backends import LocalPtyBackend, LocalTmuxBackend  # noqa: E402
from broker import TerminalBroker  # noqa: E402
from k8s_backend import (  # noqa: E402
    KubernetesWarmPoolBackend,
    audit_warm_pod_security,
    build_warm_pod_manifest,
)
from session_agent import SessionAgentServer, compute_agent_signature  # noqa: E402
from ws_protocol import OP_BINARY, OP_TEXT, SyncWebSocketClient, WebSocketError  # noqa: E402

PINNED_PYTHON_IMAGE = (
    "registry.example.invalid/spiegel/nexus-workspaces/terminal-workbench:"
    "3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
)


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
    """End-to-end runtime verification of broker, multi-user isolation, warm pool, tmux persistence & CLI."""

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

    def test_dev_login_refuses_non_loopback_and_cluster_mode_env(self) -> None:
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

    def test_dev_login_loopback_cookie_sso_and_user_switch(self) -> None:
        proc, info = _spawn_broker_subprocess(
            ["--dev-login", "--warm-pool-size", "1", "--backend", "auto"]
        )
        self.procs.append(proc)
        base = f"http://127.0.0.1:{info['port']}"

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

    def test_cluster_auth_headers_spoofing_csrf_and_ui_csp(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice_hdrs = {
            "X-Forwarded-User": "sub-alice-cluster",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "/factory/s1/admin",
        }
        outsider_hdrs = {
            "X-Forwarded-User": "sub-outsider",
            "X-Forwarded-Preferred-Username": "mallory",
            "X-Forwarded-Groups": "/factory/s1/viewer",
        }

        # Fail-closed 401 when X-Forwarded-User is absent.
        for path in ("/", "/api/me", "/api/sessions", "/api/pool"):
            st, _, _ = _http_req(f"{base}{path}")
            self.assertEqual(st, 401, f"cluster mode must return 401 on {path} without X-Forwarded-User")

        # Dev-login routes are 404 in cluster mode.
        for dev_path in ("/login", "/logout"):
            st, _, _ = _http_req(f"{base}{dev_path}")
            self.assertEqual(st, 404)

        # Unauthorized role refused with 403.
        st, _, _ = _http_req(f"{base}/api/me", headers=outsider_hdrs)
        self.assertEqual(st, 403)

        # Client-supplied owner override rejected with 400.
        for bad_key in ("owner", "owner_sub_hash", "sub", "user"):
            st, _, _ = _http_req(
                f"{base}/api/sessions",
                method="POST",
                headers=alice_hdrs,
                body={bad_key: "forged"},
            )
            self.assertEqual(st, 400, f"client override key {bad_key} must be rejected")

        # Cross-origin mutation rejected with 403.
        st, _, _ = _http_req(
            f"{base}/api/sessions",
            method="POST",
            headers={**alice_hdrs, "Origin": "https://evil.example.invalid"},
            body={},
        )
        self.assertEqual(st, 403)

        # Strict CSP & security headers on `/` and static assets.
        for asset_path in ("/", "/assets/app.js", "/assets/terminal.js", "/assets/styles.css"):
            st, hdrs, _ = _http_req(f"{base}{asset_path}", headers=alice_hdrs)
            self.assertEqual(st, 200, f"expected 200 for {asset_path}")
            csp = hdrs.get("content-security-policy", "")
            self.assertIn("script-src 'self'", csp)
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

        # Cross-origin WebSocket upgrade refused (CSWSH protection).
        st, _, created_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice_hdrs, body={})
        self.assertEqual(st, 201)
        sid = json.loads(created_raw)["session_id"]
        with self.assertRaises(WebSocketError) as ctx:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/ws/sessions/{sid}",
                headers={**alice_hdrs, "Origin": "https://evil.example.invalid"},
            )
        self.assertIn("403", str(ctx.exception))

    def test_multi_user_isolation_concurrent_tuis_and_cross_user_404(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-iso",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "admin",
        }
        bob = {
            "X-Forwarded-User": "sub-bob-iso",
            "X-Forwarded-Preferred-Username": "bob",
            "X-Forwarded-Groups": "gitops",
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
        # Distinct slots & distinct tmux sockets.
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

    def test_warm_pool_sub_200ms_throwaway_reset_wipes_dirty_state_and_replenishes(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-reset",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
        }

        # Confirm warm pool starts 3/3 ready.
        _, _, pool_raw = _http_req(f"{base}/api/pool", headers=alice)
        pool0 = json.loads(pool_raw)
        self.assertEqual(pool0["warm_pool_size"], 3)
        self.assertEqual(pool0["warm_ready"], 3)

        # Claim warm slot (< 200 ms).
        st, _, s_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st, 201)
        sess = json.loads(s_raw)
        self.assertTrue(sess["warm_hit"])
        self.assertLess(sess["claim_latency_ms"], 200.0)
        sid = sess["session_id"]
        old_slot_id = sess["slot_id"]

        # Create dirty scratch files inside live PTY & confirm clean starter template file exists.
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

            # Trigger 1-click Throwaway OS Reset and measure actual latency (< 200 ms!).
            t0 = time.perf_counter()
            st_r, _, r_raw = _http_req(f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={})
            wall_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(st_r, 200)
            reset_data = json.loads(r_raw)
            self.assertTrue(reset_data["warm_hit"])
            self.assertLess(reset_data["reset_latency_ms"], 200.0)
            self.assertLess(wall_ms, 200.0)
            self.assertNotEqual(reset_data["slot_id"], old_slot_id)
            self.assertEqual(reset_data["reset_count"], 1)

            # Live WebSocket receives session_reset event and is seamlessly rebound to fresh clean slot!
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

        # Confirm warm pool asynchronously replenishes back to 3/3 ready.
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
        }
        st, _, s_raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st, 201)
        sid = json.loads(s_raw)["session_id"]

        # Start a background job that outputs to a file & terminal AFTER WebSocket disconnects.
        ws1 = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=alice)
        _wait_for_control(ws1, "ready")
        ws1.send_binary(
            b'(sleep 0.35; echo PERSIST_BG"_"SURVIVED >> ~/bg.log) &\r'
        )
        ws1.send_binary(b'echo LAUNCHED"_"BG\r')
        _wait_for_output(ws1, b"LAUNCHED_BG")
        ws1.close()

        # Wait while ZERO WebSocket clients are attached.
        time.sleep(0.8)

        # Reconnect fresh WebSocket -> verify tmux session & background command survived!
        ws2 = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid}", headers=alice)
        try:
            _wait_for_control(ws2, "ready")
            ws2.send_binary(b'cat ~/bg.log && echo AFTER_REATTACH"_"OK\r')
            out = _wait_for_output(ws2, b"AFTER_REATTACH_OK")
            self.assertIn(b"PERSIST_BG_SURVIVED", out)
        finally:
            ws2.close()

    def test_nexus_attach_cli_bidirectional_coattach_resize_and_single_use_token(self) -> None:
        base, port, _ = self._start_cluster_broker()
        alice = {
            "X-Forwarded-User": "sub-alice-cli",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Groups": "developer",
        }
        bob = {
            "X-Forwarded-User": "sub-bob-cli",
            "X-Forwarded-Preferred-Username": "bob",
            "X-Forwarded-Groups": "developer",
        }
        _, _, ra = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        _, _, rb = _http_req(f"{base}/api/sessions", method="POST", headers=bob, body={})
        sid_a = json.loads(ra)["session_id"]
        sid_b = json.loads(rb)["session_id"]

        # Mint single-use 60s attach token for Alice's session.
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

        # Using Alice's token against Bob's session ID is refused (403) without consuming the token for Alice?
        # Even better: verify cross-session token refusal returns 403!
        with self.assertRaises(WebSocketError) as ctx_cross:
            SyncWebSocketClient.connect(
                "127.0.0.1",
                port,
                f"/ws/sessions/{sid_b}",
                headers={"Authorization": f"Bearer {token}"},
            )
        self.assertIn("403", str(ctx_cross.exception))

        # Attach Browser WebSocket to Alice's session.
        ws_browser = SyncWebSocketClient.connect("127.0.0.1", port, f"/ws/sessions/{sid_a}", headers=alice)
        cli_proc: subprocess.Popen[bytes] | None = None
        try:
            _wait_for_control(ws_browser, "ready")

            # Launch real `nexus-attach` CLI subprocess using --token-env with explicit cols/rows (92x26)!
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

            # Wait for broker to broadcast co-attached client presence (`2`: browser + cli).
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
                    f"/ws/sessions/{sid_a}",
                    headers={"Authorization": f"Bearer {token}"},
                )
            self.assertIn("401", str(ctx_replay.exception))

            # Type command via `nexus-attach` stdin -> verify output reaches BOTH Browser WS AND CLI stdout
            # AND verify terminal size synced to 26x92!
            assert cli_proc.stdin is not None and cli_proc.stdout is not None
            cli_proc.stdin.write(b'echo FROM_CLI"_"COATTACH && stty size && echo CLI_STEP1"_"DONE\r')
            cli_proc.stdin.flush()

            browser_out = _wait_for_output(ws_browser, b"CLI_STEP1_DONE", timeout=6.0)
            self.assertIn(b"FROM_CLI_COATTACH", browser_out)
            self.assertIn(b"26 92", browser_out)

            # Verify CLI stdout also received the live output bidirectionally.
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

            # Also verify browser resize sync updates `stty size` dynamically to 30x104!
            ws_browser.send_text(json.dumps({"type": "resize", "cols": 104, "rows": 30}))
            time.sleep(0.25)
            ws_browser.send_binary(b'stty size && echo RESIZE_SYNC"_"OK\r')
            browser_out2 = _wait_for_output(ws_browser, b"RESIZE_SYNC_OK", timeout=6.0)
            self.assertIn(b"30 104", browser_out2)
        finally:
            ws_browser.close()
            if cli_proc is not None:
                _stop_proc(cli_proc)

    def test_k8s_backend_real_session_agent_proxy_hmac_latch_and_optimistic_claim(self) -> None:
        """Tests real KubernetesWarmPoolBackend + real session_agent.py pods + live WS PTY proxying."""
        secret_1 = secrets.token_hex(32)
        secret_2 = secrets.token_hex(32)

        async def _run_k8s_e2e() -> None:
            agent1 = SessionAgentServer(host="127.0.0.1", port=0, secret=secret_1, backend_mode="auto")
            agent2 = SessionAgentServer(host="127.0.0.1", port=0, secret=secret_2, backend_mode="auto")
            await agent1.start()
            await agent2.start()

            label_prefix = "workspace.example.invalid"
            pod_bad = build_warm_pod_manifest(
                pod_name="term-warm-insecure",
                namespace="terminal-workbench",
                image=PINNED_PYTHON_IMAGE,
                agent_secret=secrets.token_hex(32),
                label_prefix=label_prefix,
            )
            pod_bad["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
            pod_bad["metadata"]["resourceVersion"] = "10"
            pod_bad["status"] = {"phase": "Running", "podIP": "127.0.0.1"}

            pod_race = build_warm_pod_manifest(
                pod_name="term-warm-race",
                namespace="terminal-workbench",
                image=PINNED_PYTHON_IMAGE,
                agent_secret=secrets.token_hex(32),
                label_prefix=label_prefix,
                task_label="terminal",
            )
            pod_race["metadata"]["resourceVersion"] = "11"
            pod_race["status"] = {"phase": "Running", "podIP": "127.0.0.1"}

            pod1 = build_warm_pod_manifest(
                pod_name="term-warm-01",
                namespace="terminal-workbench",
                image=PINNED_PYTHON_IMAGE,
                agent_secret=secret_1,
                label_prefix=label_prefix,
                task_label="terminal",
            )
            pod1["metadata"]["resourceVersion"] = "12"
            pod1["metadata"]["annotations"] = {f"{label_prefix}/agent-port": str(agent1.bound_port)}
            pod1["status"] = {"phase": "Running", "podIP": "127.0.0.1"}

            pod2 = build_warm_pod_manifest(
                pod_name="term-warm-02",
                namespace="terminal-workbench",
                image=PINNED_PYTHON_IMAGE,
                agent_secret=secret_2,
                label_prefix=label_prefix,
                task_label="terminal",
            )
            pod2["metadata"]["resourceVersion"] = "13"
            pod2["metadata"]["annotations"] = {f"{label_prefix}/agent-port": str(agent2.bound_port)}
            pod2["status"] = {"phase": "Running", "podIP": "127.0.0.1"}

            # Verify fail-closed pod security audit rejects insecure pod & accepts compliant pod.
            self.assertTrue(audit_warm_pod_security(pod_bad, label_prefix))
            self.assertEqual(audit_warm_pod_security(pod1, label_prefix), [])
            # Verify A5/A7/A8 invariants on build_warm_pod_manifest.
            self.assertEqual(pod1["metadata"]["labels"]["component"], "terminal-session")
            self.assertEqual(pod1["spec"]["terminationGracePeriodSeconds"], 15)
            self.assertFalse(pod1["spec"]["automountServiceAccountToken"])
            self.assertNotIn(f"{label_prefix}/component", pod1["metadata"]["labels"])
            with self.assertRaises(ValueError):
                build_warm_pod_manifest(
                    pod_name="bad-task",
                    namespace="terminal-workbench",
                    image=PINNED_PYTHON_IMAGE,
                    agent_secret=secret_1,
                    task_label="betrieb",
                )

            pods_store: dict[str, dict[str, Any]] = {
                p["metadata"]["name"]: p for p in (pod_bad, pod_race, pod1, pod2)
            }
            created_pods: list[dict[str, Any]] = []
            deleted_pods: list[str] = []

            class _MockK8sTransport:
                def request(
                    self,
                    method: str,
                    path: str,
                    *,
                    body: dict[str, Any] | None = None,
                    content_type: str = "application/json",
                ) -> tuple[int, dict[str, Any]]:
                    del content_type
                    if method == "GET" and "/pods?" in path:
                        ready = [
                            copy.deepcopy(p)
                            for p in pods_store.values()
                            if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                        ]
                        return 200, {"items": ready}
                    if method == "POST" and path.endswith("/pods") and body is not None:
                        created = copy.deepcopy(body)
                        created["metadata"]["resourceVersion"] = str(100 + len(created_pods))
                        created["status"] = {"phase": "Running", "podIP": "127.0.0.1"}
                        pods_store[created["metadata"]["name"]] = created
                        created_pods.append(created)
                        return 201, copy.deepcopy(created)
                    if method == "PATCH" and "/pods/" in path and body is not None:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        if pname == "term-warm-race":
                            return 409, {"message": "optimistic lock conflict"}
                        cur = pods_store.get(pname)
                        if cur is None:
                            return 404, {"message": "not found"}
                        patch_meta = body.get("metadata") or {}
                        if patch_meta.get("resourceVersion") != cur["metadata"]["resourceVersion"]:
                            return 409, {"message": "resourceVersion mismatch"}
                        cur["metadata"]["labels"].update(patch_meta.get("labels") or {})
                        cur["metadata"]["ownerReferences"] = patch_meta.get("ownerReferences")
                        cur["metadata"]["resourceVersion"] = str(int(cur["metadata"]["resourceVersion"]) + 1)
                        return 200, copy.deepcopy(cur)
                    if method == "GET" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        cur = pods_store.get(pname)
                        return (200, copy.deepcopy(cur)) if cur else (404, {"message": "not found"})
                    if method == "DELETE" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        pods_store.pop(pname, None)
                        deleted_pods.append(pname)
                        return 200, {"status": "Success"}
                    return 404, {"message": f"unexpected {method} {path}"}

            backend = KubernetesWarmPoolBackend(
                namespace="terminal-workbench",
                label_prefix=label_prefix,
                warm_pool_size=2,
                session_image=PINNED_PYTHON_IMAGE,
                runtime_class_name="kata-clh-runtime-rs",
                task_label="terminal",
                manage_warm_pods=True,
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
            }
            alice_hash = compute_owner_sub_hash("sub-alice-k8s")
            bob_hash = compute_owner_sub_hash("sub-bob-k8s")

            try:
                # 1. Claim warm pod: skips insecure pod, retries after 409 race, claims term-warm-01!
                st, _, s_raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions", method="POST", headers=alice, body={}
                )
                self.assertEqual(st, 201)
                sess = json.loads(s_raw)
                sid = sess["session_id"]
                self.assertEqual(sess["slot_id"], "term-warm-01")
                self.assertEqual(
                    pods_store["term-warm-01"]["metadata"]["labels"][f"{label_prefix}/warm-pool"], "claimed"
                )
                self.assertEqual(
                    pods_store["term-warm-01"]["metadata"]["labels"][f"{label_prefix}/owner-sub-hash"],
                    alice_hash,
                )

                # 2. Live WebSocket through broker -> proxies over real WS to session_agent1 PTY!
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

                out_k8s = await asyncio.to_thread(_exercise_ws, b"K8S_AGENT_PROXY", b"OK")
                self.assertIn(b"K8S_AGENT_PROXY_OK", out_k8s)

                # 3. Direct session_agent security proofs:
                # 3a. Missing/invalid HMAC signature refused with 401.
                def _try_agent_connect(hdrs: dict[str, str]) -> str:
                    try:
                        c = SyncWebSocketClient.connect("127.0.0.1", agent1.bound_port, "/pty", headers=hdrs)
                        c.close()
                        return "200"
                    except WebSocketError as exc:
                        return str(exc)

                err_noauth = await asyncio.to_thread(_try_agent_connect, {})
                self.assertIn("401", err_noauth)

                # 3b. Immutable single-owner latch: valid HMAC for Bob on Alice-latched pod1 MUST fail 403!
                ts_now = str(int(time.time()))
                nonce_bob = secrets.token_hex(16)
                sig_bob = compute_agent_signature(secret_1, ts_now, nonce_bob, sid, bob_hash)
                err_latch = await asyncio.to_thread(
                    _try_agent_connect,
                    {
                        "X-Nexus-Agent-Timestamp": ts_now,
                        "X-Nexus-Agent-Nonce": nonce_bob,
                        "X-Nexus-Agent-Signature": sig_bob,
                        "X-Nexus-Session-Id": sid,
                        "X-Nexus-Owner-Hash": bob_hash,
                    },
                )
                self.assertIn("403", err_latch)

                # 3c. Replayed nonce rejected with 401!
                nonce_rep = secrets.token_hex(16)
                sig_rep = compute_agent_signature(secret_1, ts_now, nonce_rep, sid, alice_hash)
                rep_hdrs = {
                    "X-Nexus-Agent-Timestamp": ts_now,
                    "X-Nexus-Agent-Nonce": nonce_rep,
                    "X-Nexus-Agent-Signature": sig_rep,
                    "X-Nexus-Session-Id": sid,
                    "X-Nexus-Owner-Hash": alice_hash,
                }
                ok_first = await asyncio.to_thread(_try_agent_connect, rep_hdrs)
                self.assertEqual(ok_first, "200")
                err_replay = await asyncio.to_thread(_try_agent_connect, rep_hdrs)
                self.assertIn("401", err_replay)

                # 4. Cross-user pod deletion refused by backend.
                with self.assertRaises(PermissionError):
                    await asyncio.to_thread(backend._delete_owned_pod_sync, "term-warm-01", bob_hash)

                # 5. Throwaway Reset claims term-warm-02, deletes term-warm-01, and replenishes pool!
                st_r, _, r_raw = await asyncio.to_thread(
                    _http_req, f"{base}/api/sessions/{sid}/reset", method="POST", headers=alice, body={}
                )
                self.assertEqual(st_r, 200)
                reset_resp = json.loads(r_raw)
                self.assertEqual(reset_resp["slot_id"], "term-warm-02")
                self.assertIn("term-warm-01", deleted_pods)

                out_k8s_2 = await asyncio.to_thread(_exercise_ws, b"K8S_AGENT_POD2", b"OK")
                self.assertIn(b"K8S_AGENT_POD2_OK", out_k8s_2)

                # Wait briefly for async replenishment to create a new Kata warm pod.
                await asyncio.sleep(0.15)
                self.assertGreaterEqual(len(created_pods), 1)
                self.assertEqual(created_pods[0]["spec"]["runtimeClassName"], "kata-clh-runtime-rs")
                self.assertEqual(created_pods[0]["metadata"]["labels"][f"{label_prefix}/task"], "terminal")
            finally:
                await broker.shutdown()
                await agent1.shutdown()
                await agent2.shutdown()

        asyncio.run(_run_k8s_e2e())

    def test_local_pty_fallback_and_base_path_routing(self) -> None:
        """Verifies `--backend local-pty` (container fallback without tmux) and `--base-path /terminal`."""
        proc, info = _spawn_broker_subprocess(
            [
                "--backend",
                "local-pty",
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
        }

        st_ui, _, ui_bytes = _http_req(f"{base}/", headers=alice)
        self.assertEqual(st_ui, 200)
        self.assertIn(b'data-base-path="/terminal"', ui_bytes)

        st_c, _, raw = _http_req(f"{base}/api/sessions", method="POST", headers=alice, body={})
        self.assertEqual(st_c, 201)
        sess = json.loads(raw)
        self.assertEqual(sess["backend"], "local-pty")
        self.assertTrue(sess["warm_hit"])
        self.assertLess(sess["claim_latency_ms"], 200.0)
        sid = sess["session_id"]

        # Verify attach-token quotes URL safely and strips malicious Host injection.
        st_t, _, t_raw = _http_req(
            f"{base}/api/sessions/{sid}/attach-token",
            method="POST",
            headers={**alice, "Host": "evil.invalid;rm -rf /"},
            body={},
        )
        self.assertEqual(st_t, 200)
        t_data = json.loads(t_raw)
        self.assertNotIn("rm -rf", t_data["cli_command"])
        self.assertIn(f"127.0.0.1:{port}/terminal", t_data["cli_command"])

        # Verify PTY I/O + disconnect/reattach persistence + sub-200ms throwaway reset on local-pty.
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
            self.assertLess(rdata["reset_latency_ms"], 200.0)
            _wait_for_control(ws2, "session_reset")
            ws2.send_binary(b'test ! -e ~/pty.txt && echo PTY_WIPED"_"OK\r')
            out_w = _wait_for_output(ws2, b"PTY_WIPED_OK")
            self.assertIn(b"PTY_WIPED_OK", out_w)
        finally:
            ws2.close()


if __name__ == "__main__":
    unittest.main()
