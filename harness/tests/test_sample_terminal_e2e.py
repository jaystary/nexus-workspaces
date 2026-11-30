#!/usr/bin/env python3
# Feature: WS-UX-3c
"""Offline end-to-end verification suite for real-cluster terminal deployment & acceptance probe (#174).

Exercises strictly offline (loopback 127.0.0.1 only, zero cloud/cluster calls):
  1. Schema (`schemas/stream.schema.json`), `workspace-controller check`, `charts/boundary`,
     `charts/vcluster-values`, and `charts/terminal-workbench` render parity for
     `deploy/sample-terminal/{stream-terminal-sample.yaml,stream-terminal-kernel-sample.yaml,
     terminal-workbench-values.yaml}`.
  2. Multi-arch OCI build & push helper (`deploy/sample-terminal/push-terminal-artifacts.sh`)
     dry-run output and fail-closed input sanitization.
  3. Complete 6-check real-cluster acceptance probe (`harness/probes/terminal/probe.py`) running
     against the real `broker.py`, real `KubernetesWarmPoolBackend`, real per-pod `session_agent.py`
     instances, real `tools/terminal-workbench/nexus-attach` CLI, and a faithful loopback
     `apps-login` (Keycloak OIDC + `oauth2-proxy` + `HTTPRoute` `RequestHeaderModifier`) front-proxy:
       - unauthenticated `302` redirect + `X-Forwarded-Uri` / `X-Original-URL` spoof refusal
       - multi-user (`alice` & `bob`) concurrent TUIs, isolated pods/tmpfs, cross-user uniform `404`
       - browser WebSocket disconnect/reattach process & state persistence
       - Throwaway Reset pod destruction, dirty scratch wipe, warm-pool claim & replenishment
       - `nexus-attach` single-use `/ws/attach/<id>` token (zero cookies), resize, bidirectional I/O
       - CSWSH/CSRF `Origin` `403` defense + clean teardown leaving zero leaked pods
  4. Probe config validation fail-closed checks and planted-fault detection (proving no false pass).
"""

from __future__ import annotations

import asyncio
import base64
import copy
import html
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from jsonschema import Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_DIR = REPO_ROOT / "deploy" / "sample-terminal"
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
SCHEMAS_DIR = REPO_ROOT / "schemas"
CHARTS_DIR = REPO_ROOT / "charts"
PROBE_EXAMPLE_YAML = REPO_ROOT / "harness" / "probes" / "terminal" / "probe.example.yaml"

if str(WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator  # noqa: E402
from broker import TerminalBroker  # noqa: E402
from k8s_backend import (  # noqa: E402
    KubernetesWarmPoolBackend,
    SessionPodConfig,
    audit_warm_pod_security,
    build_warm_pod_manifest,
)
from session_agent import SessionAgentServer  # noqa: E402

from harness.probes.terminal.probe import (  # noqa: E402
    TerminalProbeConfig,
    UserCredentialSpec,
    _HttpClient,
    _resolve_oidc_redirect_target,
    authenticate_via_oidc,
    load_probe_config,
    run_terminal_probe,
)

BUILT_WORKBENCH_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
BUILT_WORKBENCH_IMAGE = (
    f"registry.example.invalid/spiegel/nexus-workspaces/terminal-workbench:"
    f"3.15.2-alpine3.24@{BUILT_WORKBENCH_DIGEST}"
)
OAUTH2_PROXY_IMAGE = (
    "registry.example.invalid/mirror/oauth2-proxy/oauth2-proxy:"
    "v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048"
)
ATTACH_SKIP_AUTH_RE = re.compile(r"^/terminal/ws/attach/[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


def _sample_installation_dict(*, with_core: bool) -> dict[str, Any]:
    """Builds a minimal W7-clean installation declaration matching `deploy/sample-terminal/`."""
    inst: dict[str, Any] = {
        "name": "sample-cluster",
        "factory": "sample-factory",
        "modelTokensPerDay": 20000000,
        "capacity": {"cpu": "64", "memory": "128Gi"},
        "identity": {
            "issuer": "https://id.example.invalid/realms/sample-factory",
            "service": "id-sys/keycloak",
            "port": 8443,
            "podSelector": {"app.kubernetes.io/name": "keycloak"},
            "adminUrl": "https://id.example.invalid/admin/realms/sample-factory",
            "tokenProxyPath": "/oidc/token",
            "groupClaim": "groups",
            "groupScheme": "/{factory}/{stream}/{role}",
        },
        "git": {
            "declarationRepo": "https://git.example.invalid/sample-factory/declarations.git",
            "apiUrl": "https://git.example.invalid/api/v1",
            "provider": "forgejo",
            "statusContext": "workspace",
        },
        "delivery": {
            "namespace": "argocd-sys",
            "podSelector": {"app.kubernetes.io/name": "argocd-application-controller"},
            "catalogSources": ["oci://registry.example.invalid/spiegel/nexus-workspaces/charts"],
        },
        "controller": {
            "namespace": "ws-ctrl",
            "podSelector": {"app.kubernetes.io/name": "workspace-controller"},
            "serviceAccount": "workspace-controller-sa",
            "identityClientId": "sample-ws-controller",
            "webhookSecretName": "git-hook-hmac",
        },
        "registry": {"url": "https://registry.example.invalid"},
        "entry": {
            "gateway": "edge-entry/stream-api-gw",
            "dataPlaneNamespace": "edge-entry",
            "podSelector": {"gateway.networking.k8s.io/gateway-name": "stream-api-gw"},
            "domain": "streams.example.invalid",
            "appDomain": "apps.example.invalid",
        },
        "host": {
            "apiServerEgress": "cniEntity",
            "cniPolicyKind": "CiliumNetworkPolicy",
            "dns": {
                "namespace": "kube-system",
                "podSelector": {"k8s-app": "kube-dns"},
                "port": 53,
            },
        },
        "storage": {
            "controlPlaneClass": "gp3-retain",
            "volumeSnapshotClass": "ebs-vsc-delete",
        },
        "rings": {
            "0": {
                "vclusterChart": "oci://registry.example.invalid/charts/vcluster:0.38.0@sha256:01bb304b1aa201971a53c117d78ba709811e7388d2dca2b87a2d24f131045bc7",
                "boundaryChart": "oci://registry.example.invalid/charts/boundary:0.1.1@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "kubernetesVersion": "1.36.6",
                "images": {
                    "vcluster": "registry.example.invalid/mirror/loft-sh/vcluster-oss:0.38.0@sha256:d8214360f7c1c62eabce0f15ca39d5a701b95bfb82b4a4bc0e9233f591e7f3d4",
                    "kubernetes": "registry.example.invalid/mirror/loft-sh/kubernetes:v1.36.6@sha256:967b956bd407adcacc5e6323bb20346c58e190d8a292cc63dea7cef60b5e9cbc",
                    "coredns": "registry.example.invalid/mirror/coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26",
                    "snapshot": "registry.example.invalid/mirror/library/python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd",
                },
            }
        },
        "sizes": {
            "medium": {
                "controlPlane": {
                    "cpu": "1",
                    "memory": "2Gi",
                    "storage": "5Gi",
                    "ephemeralStorage": "2Gi",
                },
                "workloads": {
                    "cpu": "8",
                    "memory": "16Gi",
                    "storage": "100Gi",
                    "ephemeralStorage": "40Gi",
                    "pods": 100,
                    "claims": 25,
                    "objects": 200,
                },
            }
        },
        "pools": {
            "controlPlane": {"nodeSelector": {"workspace.example.invalid/pool": "control-plane"}},
            "shared": {"nodeSelector": {"workspace.example.invalid/pool": "shared-workloads"}},
            "own": {
                "provisioner": "karpenter",
                "nodeClass": "sample-ec2-default",
                "sandboxedNodeClass": "sample-ec2-kata",
                "sandboxedNestedVirtualization": True,
                "sandboxedInstanceFamilies": ["m7i"],
            },
        },
        "runtimes": {"allowed": ["runc", "kata"], "sandboxed": "kata"},
        "dataClasses": ["public", "normal", "confidential"],
        "hostedModelClearance": "normal",
        "snapshots": {"everyHours": 24, "keep": 7},
        "labelPrefix": "workspace.example.invalid",
    }
    if with_core:
        inst["core"] = {
            "kernel": {
                "service": "kern-sys/kernel-api",
                "port": 8443,
                "podSelector": {"app.kubernetes.io/name": "kernel-node"},
            },
            "gateway": {
                "service": "edge-gw/model-gateway",
                "port": 8080,
                "podSelector": {"app.kubernetes.io/name": "edge-gateway"},
                "gatewayName": "model-gateway",
                "hostedBackend": "sample-hosted-models",
                "selfHostedBackend": "sample-self-hosted-models",
                "identityBackend": "sample-identity-token",
                "identityTokenPath": "/realms/sample-factory/protocol/openid-connect/token",
                "tokenLimitService": {"name": "sample-token-rls", "port": 8081, "domain": "sample-tokens"},
            },
            "telemetry": {
                "service": "obs-sys/otel-collector",
                "port": 4317,
                "podSelector": {"app.kubernetes.io/name": "otel-collector"},
            },
            "kernelAudience": "sample-kernel-api",
            "trustDomain": "trust.example.invalid",
            "kernelSpiffeId": "spiffe://trust.example.invalid/core/kernel",
            "controllerSpiffeId": "spiffe://trust.example.invalid/core/workspace-controller",
            "spiffeTrustBundleConfigMap": "trust-root/spire-bundle",
            "metricsQuery": "https://metrics.example.invalid/api/v1/query",
            "usageKinds": {
                "cpu": {"name": "host_cpu_mcpu_s", "unit": "mcpu-s"},
                "memory": {"name": "host_mem_mib_s", "unit": "mib-s"},
                "storage": {"name": "host_vol_gib_h", "unit": "gib-h"},
                "ownNode": {"name": "host_node_s", "unit": "node-s"},
            },
        }
    return {"schema": "workspaces/v1", "installation": inst}


def _helm_template_docs(
    chart_dir: Path,
    values_files: list[Path],
    *,
    set_args: list[str] | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    cmd = ["helm", "template", "sample-check", str(chart_dir)]
    for vf in values_files:
        cmd.extend(["-f", str(vf)])
    for s in set_args or []:
        cmd.extend(["--set", s])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return proc.returncode, [], proc.stderr
    docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
    return 0, docs, proc.stderr


class _MockAppsLoginOidcProxy:
    """Faithful loopback mirror of `HTTPRoute/apps-login` + `oauth2-proxy` + Keycloak OIDC form.

    Supports:
      - Keycloak HTML login form (`id=kc-form-login`) + PKCE/code redirect + `/oauth2/callback`
      - `__Host-ws_app` session cookie issuance & verification
      - `RequestHeaderModifier` stripping `X-Forwarded-Uri` & `X-Original-URL` on every route
        (unless `plant_bypass_x_forwarded_uri=True` for negative fail-closed testing)
      - `--skip-auth-strip-headers=true` stripping client-supplied `X-Forwarded-*` headers
      - `--skip-auth-route=GET=^/terminal/ws/attach/...` passing `X-Nexus-Attach-Token` cleanly
      - Full HTTP/1.1 + bidirectional RFC 6455 WebSocket reverse proxying to real `TerminalBroker`
    """

    def __init__(
        self,
        *,
        upstream_host: str,
        upstream_port: int,
        users: dict[str, dict[str, Any]],
        plant_bypass_x_forwarded_uri: bool = False,
        plant_inject_origin_on_post: bool = False,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.users = users
        self.plant_bypass_x_forwarded_uri = plant_bypass_x_forwarded_uri
        self.plant_inject_origin_on_post = plant_inject_origin_on_post
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self._csrf_states: dict[str, str] = {}
        self._auth_codes: dict[str, str] = {}
        self._sessions: dict[str, dict[str, Any]] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    @staticmethod
    async def _send_http(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes = b"",
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: list[str] | None = None,
    ) -> None:
        lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: close",
            *(extra_headers or []),
        ]
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    @staticmethod
    def _parse_cookies(raw: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip():
                    out[k.strip()] = v.strip()
        return out

    async def _proxy_to_upstream(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        raw_target: str,
        fwd_headers: list[tuple[str, str]],
        body: bytes,
        is_ws: bool,
    ) -> None:
        up_r, up_w = await asyncio.open_connection(self.upstream_host, self.upstream_port)
        try:
            req_lines = [f"{method} {raw_target} HTTP/1.1"]
            for k, v in fwd_headers:
                req_lines.append(f"{k}: {v}")
            up_w.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1") + body)
            await up_w.drain()

            if is_ws:
                # Relay HTTP 101 (or error response) and then full-duplex TCP frames.
                resp_head = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), timeout=10.0)
                writer.write(resp_head)
                await writer.drain()
                first_line = resp_head.split(b"\r\n", 1)[0]
                if b" 101 " not in first_line:
                    rest = await up_r.read()
                    if rest:
                        writer.write(rest)
                        await writer.drain()
                    return

                async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                    try:
                        while True:
                            chunk = await src.read(16384)
                            if not chunk:
                                break
                            dst.write(chunk)
                            await dst.drain()
                    except Exception:  # noqa: BLE001
                        pass
                    finally:
                        try:
                            dst.write_eof()
                        except Exception:  # noqa: BLE001
                            pass

                t1 = asyncio.create_task(_pipe(reader, up_w))
                t2 = asyncio.create_task(_pipe(up_r, writer))
                done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
                del done
                for p in pending:
                    p.cancel()
                    try:
                        await p
                    except BaseException:
                        pass
                return

            # Normal HTTP/1.1 response (Connection: close from broker).
            while True:
                chunk = await up_r.read(16384)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        finally:
            try:
                up_w.close()
                await up_w.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            except Exception:  # noqa: BLE001
                return
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) < 2:
                await self._send_http(writer, 400, "Bad Request")
                return
            method, raw_target = parts[0].upper(), parts[1]
            raw_headers: list[tuple[str, str]] = []
            lower: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    raw_headers.append((k.strip(), v.strip()))
                    lower[k.strip().lower()] = v.strip()

            clen = int(lower.get("content-length") or "0")
            body = await reader.readexactly(clen) if clen > 0 else b""
            parsed = urlsplit(raw_target)
            path = parsed.path
            query = parse_qs(parsed.query)
            cookies = self._parse_cookies(lower.get("cookie", ""))
            origin_base = f"http://127.0.0.1:{self.bound_port}"

            # 1. Keycloak OIDC login form + credential submit
            if path == "/realms/sample/protocol/openid-connect/auth":
                state = (query.get("state") or [""])[0]
                redirect_uri = (query.get("redirect_uri") or [f"{origin_base}/oauth2/callback"])[0]
                if method == "GET":
                    action_q = urlencode({"state": state, "redirect_uri": redirect_uri})
                    action_url = f"{origin_base}/realms/sample/protocol/openid-connect/auth?{action_q}"
                    page = (
                        "<!DOCTYPE html><html><body>"
                        f'<form id="kc-form-login" method="POST" action="{html.escape(action_url, quote=True)}">'
                        '<input name="username"><input name="password" type="password">'
                        "</form></body></html>"
                    ).encode("utf-8")
                    await self._send_http(
                        writer,
                        200,
                        "OK",
                        page,
                        content_type="text/html; charset=utf-8",
                        extra_headers=["Set-Cookie: AUTH_SESSION_ID=kc-sess-1; HttpOnly; Path=/"],
                    )
                    return
                if method == "POST":
                    form = parse_qs(body.decode("utf-8", errors="replace"))
                    uname = (form.get("username") or [""])[0]
                    pw = (form.get("password") or [""])[0]
                    urec = self.users.get(uname)
                    if urec is None or urec["password"] != pw:
                        await self._send_http(writer, 401, "Unauthorized", b"invalid credentials")
                        return
                    code = f"code-{secrets.token_hex(8)}"
                    self._auth_codes[code] = uname
                    cb_loc = f"{redirect_uri}?{urlencode({'code': code, 'state': state})}"
                    await self._send_http(writer, 302, "Found", extra_headers=[f"Location: {cb_loc}"])
                    return

            # 2. oauth2-proxy /oauth2/start & /oauth2/callback
            if path == "/oauth2/start":
                rd = (query.get("rd") or ["/terminal/"])[0]
                state = f"st-{secrets.token_hex(8)}"
                csrf_val = f"csrf-{secrets.token_hex(8)}"
                self._csrf_states[state] = f"{csrf_val}|{rd}"
                auth_q = urlencode(
                    {
                        "client_id": "stream-terminal-sample-apps",
                        "response_type": "code",
                        "redirect_uri": f"{origin_base}/oauth2/callback",
                        "state": state,
                    }
                )
                loc = f"{origin_base}/realms/sample/protocol/openid-connect/auth?{auth_q}"
                await self._send_http(
                    writer,
                    302,
                    "Found",
                    extra_headers=[
                        f"Set-Cookie: __Host-ws_app_csrf={csrf_val}; HttpOnly; SameSite=Lax; Path=/",
                        f"Location: {loc}",
                    ],
                )
                return

            if path == "/oauth2/callback":
                code = (query.get("code") or [""])[0]
                state = (query.get("state") or [""])[0]
                saved = self._csrf_states.pop(state, None)
                if not saved or "|" not in saved:
                    await self._send_http(writer, 403, "Forbidden", b"missing state")
                    return
                expected_csrf, rd = saved.split("|", 1)
                if cookies.get("__Host-ws_app_csrf") != expected_csrf:
                    await self._send_http(writer, 403, "Forbidden", b"csrf mismatch")
                    return
                uname = self._auth_codes.pop(code, None)
                if not uname or uname not in self.users:
                    await self._send_http(writer, 401, "Unauthorized", b"invalid auth code")
                    return
                sess_tok = f"sess-{secrets.token_hex(16)}"
                self._sessions[sess_tok] = self.users[uname]
                await self._send_http(
                    writer,
                    302,
                    "Found",
                    extra_headers=[
                        "Set-Cookie: __Host-ws_app_csrf=; Max-Age=0; Path=/",
                        f"Set-Cookie: __Host-ws_app={sess_tok}; HttpOnly; SameSite=Lax; Path=/",
                        f"Location: {rd}",
                    ],
                )
                return

            # 3. Gateway API RequestHeaderModifier: strip X-Forwarded-Uri & X-Original-URL on every rule!
            effective_match_path = path
            if self.plant_bypass_x_forwarded_uri and "x-forwarded-uri" in lower:
                # Planted vulnerable proxy (header-spoof simulation without RequestHeaderModifier):
                effective_match_path = lower["x-forwarded-uri"]

            # 4. --skip-auth-route for GET ^/terminal/ws/attach/<session_id>$ with --skip-auth-strip-headers=true
            strip_names = {
                "x-forwarded-user",
                "x-forwarded-email",
                "x-forwarded-groups",
                "x-forwarded-preferred-username",
                "x-forwarded-access-token",
                "x-forwarded-uri",
                "x-original-url",
            }
            if method == "GET" and ATTACH_SKIP_AUTH_RE.fullmatch(effective_match_path):
                # Faithfully mirror real `oauth2-proxy --skip-auth-route --skip-auth-strip-headers=true`:
                # strip all `X-Forwarded-*` headers and forward straight to upstream (sibling app returns 200;
                # `TerminalBroker` receives no identity headers on `/terminal/api/sessions` and returns 401!).
                if path == "/":
                    await self._send_http(writer, 200, "OK", b"sibling app ok")
                    return
                fwd = [(k, v) for k, v in raw_headers if k.lower() not in strip_names]
                is_ws = lower.get("upgrade", "").lower() == "websocket"
                await self._proxy_to_upstream(reader, writer, method, raw_target, fwd, body, is_ws)
                return

            # 5. All other routes require authenticated __Host-ws_app session cookie!
            sess_tok = cookies.get("__Host-ws_app", "")
            user_rec = self._sessions.get(sess_tok)
            if user_rec is None:
                start_loc = f"/oauth2/start?rd={quote(raw_target, safe='/')}"
                await self._send_http(writer, 302, "Found", extra_headers=[f"Location: {start_loc}"])
                return

            # Mounted authenticated sibling app at `/` behind the same `apps-login` proxy.
            if path == "/":
                await self._send_http(writer, 200, "OK", b"sibling app ok")
                return

            if not path.startswith("/terminal"):
                await self._send_http(writer, 404, "Not Found", b"no sibling app")
                return

            # Forward to real TerminalBroker with stripped client headers + verified apps-login identity headers.
            fwd = [(k, v) for k, v in raw_headers if k.lower() not in strip_names]
            if self.plant_inject_origin_on_post and method == "POST" and "origin" not in lower:
                fwd.append(("Origin", origin_base))
            fwd.extend(
                [
                    ("X-Forwarded-User", user_rec["sub"]),
                    ("X-Forwarded-Preferred-Username", user_rec["username"]),
                    ("X-Forwarded-Groups", ",".join(user_rec["groups"])),
                ]
            )
            is_ws = lower.get("upgrade", "").lower() == "websocket"
            await self._proxy_to_upstream(reader, writer, method, raw_target, fwd, body, is_ws)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class TestSampleTerminalManifestsAndHelmParity(unittest.TestCase):
    """Validates `deploy/sample-terminal/` against schema, `workspace-controller check`, and Helm charts."""

    def test_sample_streams_pass_schema_controller_check_boundary_and_vcluster(self) -> None:
        stream_schema = json.loads((SCHEMAS_DIR / "stream.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(stream_schema)

        cases = (
            ("stream-terminal-sample.yaml", "terminal-sample", False),
            ("stream-terminal-kernel-sample.yaml", "terminal-kernel-sample", True),
        )

        # Ensure workspace-controller binary is built once (cached by cargo for check-rust).
        ctrl_bin = REPO_ROOT / "controller" / "target" / "debug" / "workspace-controller"
        if not ctrl_bin.is_file():
            build_res = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--quiet",
                    "--manifest-path",
                    str(REPO_ROOT / "controller" / "Cargo.toml"),
                    "--bin",
                    "workspace-controller",
                    "--locked",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build_res.returncode,
                0,
                f"failed to build workspace-controller: {build_res.stderr}",
            )

        for filename, expected_name, uses_kernel in cases:
            with self.subTest(stream_file=filename, uses_kernel=uses_kernel):
                stream_path = DEPLOY_DIR / filename
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                self.assertEqual(list(validator.iter_errors(stream_doc)), [])
                st = stream_doc["stream"]
                self.assertEqual(st["name"], expected_name)
                self.assertEqual(st["runtime"], "sandboxed")
                self.assertEqual(st["usesKernel"], uses_kernel)
                self.assertEqual(st["access"], "gitops")
                term = st["terminal"]
                self.assertEqual(term["namespace"], "workbench")
                self.assertEqual(term["service"], "terminal-broker")
                self.assertEqual(term["port"], 7681)
                self.assertEqual(term["path"], "/terminal/")
                self.assertEqual(term["warmPoolSize"], 3)
                self.assertEqual(term["maxSessionsPerUser"], 4)
                self.assertIs(term["allowNativeAttach"], True)
                self.assertIs(term["cockpitSplitPane"], True)

                with tempfile.TemporaryDirectory(prefix="ws-ux3c-decl-") as td:
                    tmp = Path(td)
                    base_dir = tmp / "base"
                    head_dir = tmp / "head"
                    base_dir.mkdir()
                    (head_dir / "streams").mkdir(parents=True)

                    inst_doc = _sample_installation_dict(with_core=uses_kernel)
                    inst_file = head_dir / "installation.yaml"
                    inst_file.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
                    (head_dir / "tombstones.yaml").write_text(
                        "schema: workspaces/v1\ntombstones: []\n", encoding="utf-8"
                    )
                    stream_target = head_dir / "streams" / f"{expected_name}.yaml"
                    shutil.copy2(stream_path, stream_target)

                    # 1. Real `workspace-controller check` passes with 0 findings.
                    chk = subprocess.run(
                        [
                            str(ctrl_bin),
                            "check",
                            "--base",
                            str(base_dir),
                            "--head",
                            str(head_dir),
                            "--format",
                            "json",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        chk.returncode,
                        0,
                        f"workspace-controller check failed for {filename}:\n{chk.stdout}\n{chk.stderr}",
                    )
                    report = json.loads(chk.stdout)
                    self.assertEqual(report["status"], "ok")
                    self.assertEqual(report["findings"], [])

                    # 2. `charts/boundary` renders apps-login, RequestHeaderModifier, and isolated NetworkPolicies.
                    rc_b, b_docs, err_b = _helm_template_docs(
                        CHARTS_DIR / "boundary",
                        [inst_file, stream_target],
                        set_args=[f"loginProxyImage={OAUTH2_PROXY_IMAGE}"],
                    )
                    self.assertEqual(rc_b, 0, f"charts/boundary failed for {filename}: {err_b}")
                    by_kn = {(str(d["kind"]), str(d["metadata"]["name"])): d for d in b_docs}

                    ns_obj = by_kn[("Namespace", f"stream-{expected_name}")]
                    self.assertEqual(ns_obj["metadata"]["labels"]["workspace.example.invalid/terminal"], "true")
                    term_ann = json.loads(
                        ns_obj["metadata"]["annotations"]["workspace.example.invalid/terminal-json"]
                    )
                    self.assertEqual(term_ann["path"], "/terminal/")

                    dep = by_kn[("Deployment", "apps-login")]
                    args = dep["spec"]["template"]["spec"]["containers"][0]["args"]
                    self.assertIn("--proxy-websockets=true", args)
                    self.assertIn("--skip-auth-strip-headers=true", args)
                    self.assertIn(
                        "--skip-auth-route=GET=^/terminal/ws/attach/[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$",
                        args,
                    )
                    self.assertIn(f"--allowed-group=/sample-factory/{expected_name}/developer", args)
                    self.assertIn(f"--allowed-group=/sample-factory/{expected_name}/gitops", args)

                    route = by_kn[("HTTPRoute", "apps-login")]
                    backend_rules = [r for r in route["spec"]["rules"] if r.get("backendRefs")]
                    redirect_rules = [r for r in route["spec"]["rules"] if not r.get("backendRefs")]
                    self.assertGreaterEqual(len(backend_rules), 2)
                    for rule in backend_rules:
                        filters = rule.get("filters") or []
                        removed = [
                            hdr
                            for flt in filters
                            if flt.get("type") == "RequestHeaderModifier"
                            for hdr in (flt.get("requestHeaderModifier") or {}).get("remove") or []
                        ]
                        self.assertIn("X-Forwarded-Uri", removed)
                        self.assertIn("X-Original-URL", removed)
                    self.assertEqual(
                        redirect_rules,
                        [
                            {
                                "matches": [{"path": {"type": "Exact", "value": "/"}}],
                                "filters": [
                                    {
                                        "type": "RequestRedirect",
                                        "requestRedirect": {
                                            "path": {"type": "ReplaceFullPath", "replaceFullPath": "/terminal/"},
                                            "statusCode": 302,
                                        },
                                    }
                                ],
                            }
                        ],
                    )

                    for np_name in (
                        "allow-app-terminal-broker",
                        "allow-terminal-session-ingress",
                        "allow-terminal-broker-to-sessions",
                        "allow-terminal-broker-to-control-plane",
                        "allow-control-plane-ingress-from-terminal-broker",
                    ):
                        self.assertIn(("NetworkPolicy", np_name), by_kn)

                    # 3. `charts/vcluster-values` replicates workbench/terminal-broker -> app-terminal-broker.
                    rc_v, v_docs, err_v = _helm_template_docs(
                        CHARTS_DIR / "vcluster-values",
                        [inst_file, stream_target],
                    )
                    self.assertEqual(rc_v, 0, f"charts/vcluster-values failed for {filename}: {err_v}")
                    vc_cfg = v_docs[0]
                    to_host = vc_cfg["networking"]["replicateServices"]["toHost"]
                    self.assertIn(
                        {"from": "workbench/terminal-broker", "to": "app-terminal-broker"},
                        to_host,
                    )

    def test_terminal_workbench_values_fail_closed_and_match_sample_stream(self) -> None:
        values_path = DEPLOY_DIR / "terminal-workbench-values.yaml"
        sample_stream = yaml.safe_load((DEPLOY_DIR / "stream-terminal-sample.yaml").read_text(encoding="utf-8"))[
            "stream"
        ]
        vals = yaml.safe_load(values_path.read_text(encoding="utf-8"))

        # 1. Bare values file leaves image.digest empty -> MUST fail closed!
        rc_bare, _, err_bare = _helm_template_docs(CHARTS_DIR / "terminal-workbench", [values_path])
        self.assertNotEqual(rc_bare, 0, "terminal-workbench-values.yaml without image.digest must fail closed")
        self.assertIn("image.digest", err_bare)

        # 2. Supplying an immutable digest passes helm lint & helm template cleanly!
        lint_proc = subprocess.run(
            [
                "helm",
                "lint",
                str(CHARTS_DIR / "terminal-workbench"),
                "-f",
                str(values_path),
                "--set",
                f"image.digest={BUILT_WORKBENCH_DIGEST}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(lint_proc.returncode, 0, f"helm lint failed: {lint_proc.stdout}\n{lint_proc.stderr}")

        rc_ok, docs, err_ok = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=[f"image.digest={BUILT_WORKBENCH_DIGEST}"],
        )
        self.assertEqual(rc_ok, 0, f"helm template failed: {err_ok}")
        by_kn = {(str(d["kind"]), str(d["metadata"]["name"])): d for d in docs}

        # Verify 1-to-1 parity with stream-terminal-sample.yaml
        st_term = sample_stream["terminal"]
        self.assertEqual(vals["streamName"], sample_stream["name"])
        self.assertEqual(vals["broker"]["replicas"], 1)
        self.assertIs(vals["devLogin"], False)
        self.assertEqual(vals["sessionPod"]["runtimeClassName"], "kata")

        cm = by_kn[("ConfigMap", "terminal-broker-config")]
        cfg = json.loads(cm["data"]["config.json"])
        self.assertEqual(cfg["namespace"], st_term["namespace"])
        self.assertEqual(cfg["service"], st_term["service"])
        self.assertEqual(cfg["port"], st_term["port"])
        self.assertEqual(cfg["path"], st_term["path"])
        self.assertEqual(cfg["roles"], st_term["roles"])
        self.assertEqual(cfg["warmPoolSize"], st_term["warmPoolSize"])
        self.assertEqual(cfg["maxSessionsPerUser"], st_term["maxSessionsPerUser"])
        self.assertEqual(cfg["maxTotalSessions"], st_term["maxTotalSessions"])
        self.assertEqual(cfg["idleTimeoutMinutes"], st_term["idleTimeoutMinutes"])
        self.assertEqual(cfg["allowNativeAttach"], st_term["allowNativeAttach"])
        self.assertEqual(cfg["cockpitSplitPane"], st_term["cockpitSplitPane"])
        self.assertEqual(cfg["taskLabel"], "terminal")

        # Verify ConfigMap -> SessionPodConfig -> build_warm_pod_manifest passes restricted-PSS security audit!
        pod_cfg = SessionPodConfig.from_config_dict(cfg)
        manifest = build_warm_pod_manifest(
            pod_name="term-warm-parity01",
            namespace=cfg["namespace"],
            secret_name="term-warm-parity01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg["labelPrefix"],
        )
        manifest["metadata"]["uid"] = "uid-parity-01"
        manifest["status"] = {
            "phase": "Running",
            "podIP": "127.0.0.1",
            "conditions": [{"type": "Ready", "status": "True"}],
        }
        self.assertEqual(
            audit_warm_pod_security(
                manifest,
                cfg["labelPrefix"],
                expected_image=BUILT_WORKBENCH_IMAGE,
                expected_uid="uid-parity-01",
            ),
            [],
        )
        self.assertEqual(manifest["spec"]["runtimeClassName"], "kata")


class TestPushTerminalArtifactsHelper(unittest.TestCase):
    """Validates `deploy/sample-terminal/push-terminal-artifacts.sh` dry-run and fail-closed guards."""

    SCRIPT = DEPLOY_DIR / "push-terminal-artifacts.sh"

    def test_dry_run_formats_multiarch_image_and_oci_chart_commands(self) -> None:
        proc = subprocess.run(
            ["bash", str(self.SCRIPT), "--registry", "https://registry.example.invalid/", "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"dry-run failed: {proc.stderr}")
        self.assertIn("registry=registry.example.invalid", proc.stdout)
        tag_match = re.search(r"^dry-run: image_tag=(3\.15\.2-alpine3\.24-[0-9a-f]{12})$", proc.stdout, re.M)
        self.assertIsNotNone(
            tag_match, f"expected commit-unique default image tag in stdout:\n{proc.stdout}"
        )
        assert tag_match is not None
        expected_tag = tag_match.group(1)
        self.assertIn("TERMINAL_WORKBENCH_PLATFORMS=linux/amd64,linux/arm64", proc.stdout)
        self.assertIn(
            f"TERMINAL_WORKBENCH_IMAGE_TAG=registry.example.invalid/spiegel/nexus-workspaces/terminal-workbench:{expected_tag}",
            proc.stdout,
        )
        self.assertIn("TERMINAL_WORKBENCH_METADATA_FILE=<tmp-dir>/image-metadata.json", proc.stdout)
        self.assertNotIn("imagetools inspect", proc.stdout)
        self.assertIn("tools/terminal-workbench/build-image.sh", proc.stdout)
        self.assertIn(
            "dry-run: chart_exists_guard=helm show chart oci://registry.example.invalid/spiegel/nexus-workspaces/charts/terminal-workbench --version ",
            proc.stdout,
        )
        self.assertIn("oci://registry.example.invalid/spiegel/nexus-workspaces/charts", proc.stdout)

        proc_force = subprocess.run(
            [
                "bash",
                str(self.SCRIPT),
                "--registry",
                "oci://registry.example.invalid:5000",
                "--skip-image",
                "--force-chart",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_force.returncode, 0, proc_force.stderr)
        self.assertNotIn("image_cmd=", proc_force.stdout)
        self.assertNotIn("chart_exists_guard=", proc_force.stdout)
        self.assertIn("oci://registry.example.invalid:5000/spiegel/nexus-workspaces/charts", proc_force.stdout)

    def test_invalid_inputs_fail_closed(self) -> None:
        bad_invocations = (
            ["--dry-run"],
            ["--registry", "https://", "--dry-run"],
            ["--registry", "registry.example.invalid", "--skip-image", "--skip-chart", "--dry-run"],
            ["--registry", "registry.example.invalid;id", "--dry-run"],
            ["--registry", "user:pass@registry.example.invalid", "--dry-run"],
            ["--registry", "registry.example.invalid", "--image-repo", "../escape", "--dry-run"],
            ["--registry", "registry.example.invalid", "--image-tag", "bad/tag", "--dry-run"],
            ["--registry", "registry.example.invalid", "--image-tag", "latest", "--dry-run"],
            ["--registry", "registry.example.invalid", "--image-tag", "LATEST", "--dry-run"],
        )
        for args in bad_invocations:
            with self.subTest(args=args):
                proc = subprocess.run(
                    ["bash", str(self.SCRIPT), *args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected refusal for {args}")


class TestSampleTerminalEndToEndProbe(unittest.TestCase):
    """Runs the real-cluster multi-user acceptance probe end-to-end offline against real broker + session_agent."""

    def _run_probe_against_stack(
        self,
        *,
        plant_bypass_x_forwarded_uri: bool = False,
        plant_inject_origin_on_post: bool = False,
        enable_k8s_pod_inspection: bool = False,
        sibling_path: str = "/",
    ) -> dict[str, Any]:
        label_prefix = "workspace.example.invalid"
        store_lock = threading.Lock()
        pods_store: dict[str, dict[str, Any]] = {}
        secrets_store: dict[str, dict[str, Any]] = {}
        deleted_pods: list[str] = []
        deleted_secrets: list[str] = []
        live_agents: dict[str, SessionAgentServer] = {}
        uid_counter = 0

        users = {
            "alice": {
                "sub": "oidc-sub-alice-01",
                "username": "alice",
                "password": "synthetic-alice-pw",
                "groups": ["/sample-factory/terminal-sample/developer"],
            },
            "bob": {
                "sub": "oidc-sub-bob-02",
                "username": "bob",
                "password": "synthetic-bob-pw",
                "groups": ["/sample-factory/terminal-sample/gitops"],
            },
        }

        async def _harness() -> dict[str, Any]:
            loop = asyncio.get_running_loop()

            async def _spawn_agent(pod_name: str, raw_secret: str) -> int:
                ag = SessionAgentServer(
                    host="127.0.0.1",
                    port=0,
                    secret=raw_secret,
                    backend_mode="local-tmux" if shutil.which("tmux") else "local-pty",
                )
                await ag.start()
                live_agents[pod_name] = ag
                return ag.bound_port

            class _MockK8sTransport:
                def request(
                    self,
                    method: str,
                    path: str,
                    body: dict[str, Any] | None = None,
                    *,
                    content_type: str = "application/json",
                ) -> tuple[int, dict[str, Any]]:
                    del content_type
                    nonlocal uid_counter
                    if method == "GET" and "/pods?" in path:
                        with store_lock:
                            items = list(pods_store.values())
                            if "warm-pool%3Dready" in path or "warm-pool=ready" in path:
                                items = [
                                    p
                                    for p in items
                                    if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                                ]
                            snap = [copy.deepcopy(p) for p in items]
                        return 200, {"items": snap}
                    if method == "POST" and path.endswith("/pods") and body is not None:
                        with store_lock:
                            uid_counter += 1
                            pname = body["metadata"]["name"]
                            created = copy.deepcopy(body)
                            created["metadata"]["uid"] = f"uid-e2e-{uid_counter}"
                            created["metadata"]["resourceVersion"] = "1"
                            created["status"] = {
                                "phase": "Running",
                                "podIP": "127.0.0.1",
                                "conditions": [{"type": "Ready", "status": "True"}],
                            }
                            pods_store[pname] = created
                            snap = copy.deepcopy(created)
                        return 201, snap
                    if method == "POST" and path.endswith("/secrets") and body is not None:
                        sname = body["metadata"]["name"]
                        owner_pod = body["metadata"]["ownerReferences"][0]["name"]
                        raw_sec = base64.b64decode(body["data"]["secret"]).decode("utf-8")
                        fut = asyncio.run_coroutine_threadsafe(_spawn_agent(owner_pod, raw_sec), loop)
                        ag_port = fut.result(timeout=10.0)
                        with store_lock:
                            secrets_store[sname] = copy.deepcopy(body)
                            pods_store[owner_pod]["metadata"].setdefault("annotations", {})[
                                f"{label_prefix}/agent-port"
                            ] = str(ag_port)
                        return 201, copy.deepcopy(body)
                    if method == "PATCH" and "/pods/" in path and body is not None:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        with store_lock:
                            cur = pods_store.get(pname)
                            if cur is None:
                                return 404, {"message": "not found"}
                            patch_meta = body.get("metadata") or {}
                            if patch_meta.get("resourceVersion") != cur["metadata"]["resourceVersion"]:
                                return 409, {"message": "resourceVersion mismatch"}
                            cur["metadata"]["labels"].update(patch_meta.get("labels") or {})
                            cur["metadata"]["resourceVersion"] = str(int(cur["metadata"]["resourceVersion"]) + 1)
                            snap = copy.deepcopy(cur)
                        return 200, snap
                    if method == "GET" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        with store_lock:
                            cur = pods_store.get(pname)
                            snap = copy.deepcopy(cur) if cur else None
                        return (200, snap) if snap is not None else (404, {"message": "not found"})
                    if method == "DELETE" and "/pods/" in path:
                        pname = path.rsplit("/pods/", 1)[1].split("?", 1)[0]
                        with store_lock:
                            pods_store.pop(pname, None)
                            deleted_pods.append(pname)
                        return 200, {"status": "Success"}
                    if method == "DELETE" and "/secrets/" in path:
                        sname = path.rsplit("/secrets/", 1)[1].split("?", 1)[0]
                        with store_lock:
                            secrets_store.pop(sname, None)
                            deleted_secrets.append(sname)
                        return 200, {"status": "Success"}
                    return 404, {"message": f"unexpected {method} {path}"}

            pod_cfg = SessionPodConfig(
                image=BUILT_WORKBENCH_IMAGE,
                agent_port=7682,
                runtime_class_name="kata",
                task_label="terminal",
            )
            backend = KubernetesWarmPoolBackend(
                namespace="workbench",
                pod_config=pod_cfg,
                label_prefix=label_prefix,
                warm_pool_size=3,
                transport=_MockK8sTransport(),
            )
            auth = Authenticator(
                dev_login=False,
                allowed_roles=("developer", "gitops"),
                group_scheme="/{factory}/{stream}/{role}",
                factory_name="sample-factory",
                stream_name="terminal-sample",
            )
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                max_sessions_per_user=4,
                max_total_sessions=16,
                base_path="/terminal",
                label_prefix=label_prefix,
                stream_name="terminal-sample",
            )
            await broker.start()
            proxy = _MockAppsLoginOidcProxy(
                upstream_host="127.0.0.1",
                upstream_port=broker.bound_port,
                users=users,
                plant_bypass_x_forwarded_uri=plant_bypass_x_forwarded_uri,
                plant_inject_origin_on_post=plant_inject_origin_on_post,
            )
            await proxy.start()

            try:
                cfg = TerminalProbeConfig(
                    terminal_url=f"http://127.0.0.1:{proxy.bound_port}/terminal/",
                    user_a=UserCredentialSpec(username="alice", password_env="PROBE_PW_A"),
                    user_b=UserCredentialSpec(username="bob", password_env="PROBE_PW_B"),
                    sibling_path=sibling_path,
                    terminal_namespace="workbench" if enable_k8s_pod_inspection else "",
                    allow_http_only=not enable_k8s_pod_inspection,
                    label_prefix=label_prefix,
                    expected_runtime_class="kata" if enable_k8s_pod_inspection else "",
                    expected_warm_pool_size=3,
                    timeout_seconds=12.0,
                    pool_replenish_timeout_seconds=10.0,
                )
                probe_env = {
                    "PROBE_PW_A": users["alice"]["password"],
                    "PROBE_PW_B": users["bob"]["password"],
                }
                if enable_k8s_pod_inspection:
                    from unittest import mock
                    from harness.probes.terminal import probe as terminal_probe_mod

                    def _safe_list_pods(_c: Any) -> list[dict[str, Any]]:
                        with store_lock:
                            return [copy.deepcopy(p) for p in pods_store.values()]

                    with mock.patch.object(
                        terminal_probe_mod,
                        "_kubectl_list_session_pods",
                        side_effect=_safe_list_pods,
                    ):
                        report = await asyncio.to_thread(run_terminal_probe, cfg, env=probe_env)
                else:
                    report = await asyncio.to_thread(run_terminal_probe, cfg, env=probe_env)
                # Wait briefly for any trailing background replenish task so we can assert exact standing warm pods.
                if backend._replenish_task is not None and not backend._replenish_task.done():
                    await asyncio.wait_for(asyncio.shield(backend._replenish_task), timeout=5.0)
                with store_lock:
                    claimed_remaining = [
                        pn
                        for pn, p in pods_store.items()
                        if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "claimed"
                    ]
                    warm_ready_pods = [
                        pn
                        for pn, p in pods_store.items()
                        if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                        and p["status"].get("phase") == "Running"
                    ]
                    del_pods_snap = list(deleted_pods)
                    del_secs_snap = list(deleted_secrets)
                return {
                    "report": report,
                    "claimed_remaining": claimed_remaining,
                    "warm_ready_pods": warm_ready_pods,
                    "deleted_pods": del_pods_snap,
                    "deleted_secrets": del_secs_snap,
                    "owned_after_probe": len(backend._owned_pods),
                }
            finally:
                await proxy.shutdown()
                await broker.shutdown()
                for ag in list(live_agents.values()):
                    await ag.shutdown()
                self.assertEqual(backend._owned_pods, {}, "broker shutdown must clean up all owned pods")

        return asyncio.run(_harness())

    def test_full_six_check_multi_user_probe_passes_against_real_broker_and_agents(self) -> None:
        outcome = self._run_probe_against_stack(
            plant_bypass_x_forwarded_uri=False,
            enable_k8s_pod_inspection=True,
        )
        report = outcome["report"]
        rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        self.assertTrue(report.passed, f"terminal acceptance probe failed:\n{rendered}")
        self.assertEqual(len(report.checks), 6)
        self.assertEqual(report.cleanup_errors, [])
        self.assertEqual(
            [c.name for c in report.checks],
            [
                "auth_gate_and_header_spoof",
                "multi_user_isolation",
                "disconnect_reattach_persistence",
                "throwaway_reset",
                "native_attach_cli",
                "cswsh_origin_defense",
            ],
        )

        # Verify Check 1 exercised the mounted sibling app AND Check 2 exercised post-login authorized-group spoofing!
        by_name = {c.name: c for c in report.checks}
        c1_details = by_name["auth_gate_and_header_spoof"].details
        self.assertEqual(c1_details["spoofTerminalApiStatus"], 302)
        self.assertTrue(c1_details["siblingCheck"]["mounted"])
        self.assertEqual(c1_details["siblingCheck"]["status"], 302)
        self.assertTrue(by_name["multi_user_isolation"].details["authorizedGroupSpoofChecked"])

        # Verify K8s pod inspection verified all 4 claimed Kata pods AND Throwaway Reset pod swap + live pool replenishment!
        iso_k8s = by_name["multi_user_isolation"].details["k8sPodVerification"]
        self.assertTrue(iso_k8s["checked"])
        self.assertEqual(iso_k8s["runtimeClassName"], "kata")
        self.assertEqual(len(iso_k8s["verifiedPods"]), 4)
        reset_details = by_name["throwaway_reset"].details
        self.assertTrue(reset_details["warmHit"])
        self.assertTrue(reset_details["k8sResetVerified"])
        self.assertTrue(reset_details["podLevelDeletionVerified"])
        self.assertIn(reset_details["previousSlotId"], outcome["deleted_pods"])
        self.assertIn(f"{reset_details['previousSlotId']}-secret", outcome["deleted_secrets"])
        self.assertGreaterEqual(int(reset_details["poolWarmReady"]), 3)
        self.assertEqual(len(outcome["warm_ready_pods"]), 3, "standing warm pool must replenish to 3 Running pods")

        # Verify nexus-attach verified resize (42x132), bidirectional co-attach, single-use replay 401, Origin 403.
        cli_details = by_name["native_attach_cli"].details
        self.assertEqual(cli_details["verifiedResize"], "42x132")
        self.assertTrue(cli_details["bidirectionalCoAttach"])
        self.assertEqual(cli_details["singleUseReplayStatus"], 401)
        self.assertEqual(cli_details["mismatchedOriginAttachStatus"], 403)

        # Verify zero leaked claimed pods after probe teardown!
        self.assertEqual(outcome["claimed_remaining"], [])

        # Verify zero credentials, cookies, or attach tokens leak into the JSON report!
        for secret_needle in ("synthetic-alice-pw", "synthetic-bob-pw", "__Host-ws_app", "nat1."):
            self.assertNotIn(secret_needle, rendered)

    def test_planted_x_forwarded_uri_auth_bypass_returning_broker_401_is_caught(self) -> None:
        # With sibling_path="" the probe hits ONLY /terminal/api/sessions with spoofed X-Forwarded-Uri.
        # Real `oauth2-proxy --skip-auth-route --skip-auth-strip-headers=true` strips headers and forwards
        # to real TerminalBroker, which returns HTTP 401. Check 1 MUST reject HTTP 401 (only 302 to IdP passes!).
        outcome = self._run_probe_against_stack(
            plant_bypass_x_forwarded_uri=True,
            enable_k8s_pod_inspection=False,
            sibling_path="",
        )
        report = outcome["report"]
        self.assertFalse(report.passed, "probe MUST fail when X-Forwarded-Uri bypasses oauth2-proxy into broker 401")
        c1 = next(c for c in report.checks if c.name == "auth_gate_and_header_spoof")
        self.assertFalse(c1.passed)
        self.assertIn("HTTP 401", c1.error or "")

    def test_unexpected_201_on_negative_post_is_cleaned_up_without_pod_leak(self) -> None:
        # Simulate a broken CSRF/Origin gate returning 201 on Check 6's missing-Origin POST:
        # Check 6 MUST fail AND `finally:` MUST delete the unexpectedly created session (zero leaked pods!).
        outcome = self._run_probe_against_stack(
            plant_inject_origin_on_post=True,
            enable_k8s_pod_inspection=True,
        )
        report = outcome["report"]
        self.assertFalse(report.passed)
        c6 = next(c for c in report.checks if c.name == "cswsh_origin_defense")
        self.assertFalse(c6.passed)
        self.assertIn("HTTP 201", c6.error or "")
        self.assertEqual(report.cleanup_errors, [])
        self.assertEqual(outcome["claimed_remaining"], [], "unexpectedly created session must be cleaned up")

    def test_refresh_pool_telemetry_coalesces_concurrent_calls_and_updates_pending_to_ready(self) -> None:
        # Proves `GET /api/pool` via `refresh_pool_telemetry()`:
        #  1. reports live Running+Ready warm pods after Pending -> Ready transition, and
        #  2. coalesces 20 concurrent calls under the single-flight lock + 1s TTL into strictly 1 K8s pod LIST.
        label_prefix = "workspace.example.invalid"
        pod_cfg = SessionPodConfig(
            image=BUILT_WORKBENCH_IMAGE,
            agent_port=7682,
            runtime_class_name="kata",
            task_label="terminal",
        )
        pods: dict[str, dict[str, Any]] = {}
        uid_seq = 0
        list_calls = 0
        list_lock = threading.Lock()

        class _PendingThenReadyTransport:
            def request(
                self,
                method: str,
                path: str,
                body: dict[str, Any] | None = None,
                *,
                content_type: str = "application/json",
            ) -> tuple[int, dict[str, Any]]:
                del content_type
                nonlocal uid_seq, list_calls
                if method == "GET" and "/pods?" in path:
                    time.sleep(0.02)
                    with list_lock:
                        list_calls += 1
                    return 200, {"items": [copy.deepcopy(p) for p in pods.values()]}
                if method == "POST" and path.endswith("/pods") and body is not None:
                    uid_seq += 1
                    created = copy.deepcopy(body)
                    created["metadata"]["uid"] = f"uid-pend-{uid_seq}"
                    created["metadata"]["resourceVersion"] = "1"
                    created["status"] = {"phase": "Pending", "conditions": []}
                    pods[created["metadata"]["name"]] = created
                    return 201, copy.deepcopy(created)
                if method == "POST" and path.endswith("/secrets") and body is not None:
                    return 201, copy.deepcopy(body)
                if method == "DELETE":
                    return 200, {"status": "Success"}
                return 404, {"message": "not found"}

        async def _run() -> tuple[dict[str, object], list[dict[str, object]], int]:
            nonlocal list_calls
            backend = KubernetesWarmPoolBackend(
                namespace="workbench",
                pod_config=pod_cfg,
                label_prefix=label_prefix,
                warm_pool_size=2,
                transport=_PendingThenReadyTransport(),
            )
            await backend.start()
            before = backend.pool_telemetry()
            for p in pods.values():
                p["status"] = {
                    "phase": "Running",
                    "podIP": "127.0.0.1",
                    "conditions": [{"type": "Ready", "status": "True"}],
                }
            with list_lock:
                list_calls = 0
            results = list(await asyncio.gather(*(backend.refresh_pool_telemetry() for _ in range(20))))
            with list_lock:
                observed_lists = list_calls
            await backend.shutdown()
            return before, results, observed_lists

        before, results, observed_lists = asyncio.run(_run())
        self.assertEqual(before["warm_ready"], 0)
        self.assertEqual(observed_lists, 1, f"expected strictly 1 K8s pod LIST for 20 concurrent calls, got {observed_lists}")
        self.assertEqual(len(results), 20)
        for snap in results:
            self.assertEqual(snap["warm_ready"], 2)
            self.assertEqual(snap["warm_provisioning"], 0)


class TestProbeConfigValidation(unittest.TestCase):
    """Validates `harness/probes/terminal/probe.example.yaml`, fail-closed configs, and TLS downgrade refusal."""

    def test_example_config_validates_via_api_and_cli(self) -> None:
        cfg = load_probe_config(PROBE_EXAMPLE_YAML)
        self.assertEqual(cfg.terminal_url, "https://terminal-sample.apps.example.invalid/terminal/")
        self.assertEqual(cfg.terminal_namespace, "workbench")
        self.assertIs(cfg.allow_http_only, False)
        self.assertEqual(cfg.expected_runtime_class, "kata")
        self.assertEqual(cfg.expected_warm_pool_size, 3)

        proc = subprocess.run(
            [sys.executable, "-m", "harness.probes.terminal", "validate-config", "--config", str(PROBE_EXAMPLE_YAML)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["valid"])

    def test_invalid_probe_configs_fail_closed_and_allow_http_only_opt_in_works(self) -> None:
        base = yaml.safe_load(PROBE_EXAMPLE_YAML.read_text(encoding="utf-8"))
        bad_cases: list[tuple[str, Any]] = [
            ("literal-password", lambda d: d["userA"].__setitem__("password", "nope")),
            ("literal-cookie", lambda d: d["userB"].__setitem__("cookie", "__Host-ws_app=xyz")),
            ("unknown-top-key", lambda d: d.__setitem__("extraKey", True)),
            ("bad-schema", lambda d: d.__setitem__("schema", "wrong/v1")),
            ("plaintext-non-loopback", lambda d: d.__setitem__("terminalUrl", "http://terminal.example.invalid/terminal/")),
            ("same-users", lambda d: d["userB"].__setitem__("username", d["userA"]["username"])),
            ("no-cred-env", lambda d: (d["userA"].__setitem__("passwordEnv", ""), d["userA"].__setitem__("cookieEnv", ""))),
            ("traversal-sibling", lambda d: d.__setitem__("siblingPath", "/../etc/passwd")),
            ("empty-namespace-without-opt-in", lambda d: d.__setitem__("terminalNamespace", "")),
            ("non-bool-allow-http-only", lambda d: d.__setitem__("allowHttpOnly", "yes")),
        ]
        with tempfile.TemporaryDirectory(prefix="ws-ux3c-cfg-") as td:
            for name, mut in bad_cases:
                with self.subTest(case=name):
                    doc = copy.deepcopy(base)
                    mut(doc)
                    p = Path(td) / f"{name}.yaml"
                    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_probe_config(p)

            # Explicit allowHttpOnly: true permits empty terminalNamespace.
            opt_doc = copy.deepcopy(base)
            opt_doc["terminalNamespace"] = ""
            opt_doc["allowHttpOnly"] = True
            opt_path = Path(td) / "http-only.yaml"
            opt_path.write_text(yaml.safe_dump(opt_doc, sort_keys=False), encoding="utf-8")
            opt_cfg = load_probe_config(opt_path)
            self.assertEqual(opt_cfg.terminal_namespace, "")
            self.assertIs(opt_cfg.allow_http_only, True)

    def test_oidc_https_downgrade_and_cross_host_form_action_are_refused(self) -> None:
        from unittest import mock

        client = _HttpClient(timeout=5.0)
        downgrade_resp = (302, {"location": ["http://id.example.invalid/realms/sample/auth"]}, b"")
        with mock.patch.object(client, "request", return_value=downgrade_resp):
            with self.assertRaisesRegex(RuntimeError, "plaintext scheme downgrade"):
                _resolve_oidc_redirect_target(
                    client,
                    "https://terminal-sample.apps.example.invalid/terminal/",
                    origin="https://terminal-sample.apps.example.invalid",
                    use_tls=True,
                )
            with self.assertRaisesRegex(RuntimeError, "plaintext scheme downgrade"):
                authenticate_via_oidc(
                    client,
                    terminal_url="https://terminal-sample.apps.example.invalid/terminal/",
                    origin="https://terminal-sample.apps.example.invalid",
                    user=UserCredentialSpec(username="alice", password_env="PW_A"),
                    env={"PW_A": "synthetic-pw"},
                )

        cross_host_seq = [
            (302, {"location": ["https://id.example.invalid/realms/sample/auth"]}, b""),
            (
                200,
                {},
                b'<form id="kc-form-login" method="POST" action="https://attacker.example.invalid/steal"></form>',
            ),
        ]
        with mock.patch.object(client, "request", side_effect=cross_host_seq):
            with self.assertRaisesRegex(RuntimeError, "cross-host OIDC login form action"):
                authenticate_via_oidc(
                    client,
                    terminal_url="https://terminal-sample.apps.example.invalid/terminal/",
                    origin="https://terminal-sample.apps.example.invalid",
                    user=UserCredentialSpec(username="alice", password_env="PW_A"),
                    env={"PW_A": "synthetic-pw"},
                )


if __name__ == "__main__":
    unittest.main()
