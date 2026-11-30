#!/usr/bin/env python3
# Feature: WS-UX-4e
"""Offline end-to-end verification suite for Hybrid Desktop deployment bundle & acceptance probe (#186).

Exercises strictly offline (loopback 127.0.0.1 only, zero cloud/cluster calls):
  1. Schema (`schemas/stream.schema.json`), real `workspace-controller check`, `charts/boundary`,
     `charts/vcluster-values`, and `charts/terminal-workbench` render parity + fail-closed guards for
     `deploy/sample-terminal/{stream-desktop-sample.yaml,desktop-workbench-values.yaml}`.
  2. Multi-arch OCI build & push helper (`deploy/sample-terminal/push-terminal-artifacts.sh --flavor desktop`)
     dry-run output, bundle verification (`tools/terminal-workbench/build-image.sh --desktop --verify-bundle-only`),
     and fail-closed input sanitization.
  3. Complete 6-check Hybrid Desktop multi-user acceptance probe (`harness/probes/terminal/desktop_probe.py`)
     running against:
       - shared loopback Keycloak OIDC IdP (`KEYCLOAK_IDENTITY` SSO cookie across origins),
       - upfront Connect Portal proxy + renderer matching `controller/crates/workspace-controller/src/connect/html.rs`
         (strict zero-JS CSP, `Open Desktop` + `Open Terminal` links, zero unauthorized Stream leakage, `404` on
         `/kubeconfig/<unauthorized>`),
       - Stream `apps-login` reverse proxy (`RequestHeaderModifier` header strip, Silent SSO with zero re-login,
         HTTP + full-duplex RFC 6455 WebSocket proxying),
       - REAL `TerminalBroker` + REAL `KubernetesWarmPoolBackend` (`Pending -> Running` readiness & `404` detach
         polling, persistent-per-user `work-<owner-sub-hash>` RWO PVCs) + REAL per-pod `SessionAgentServer`
         (`/pty`, `/exec`, non-root `/9p` `9p2000.L`, unidirectional `/session-context` + `/git-push-grant` +
         in-pod `LoopbackGitCredentialServer` + executable `tools/terminal-workbench/desktop/git-credential-nexus`),
       - REAL per-pod `GatewayControlServer` + `SpiffeGatewayForwarder` (receiving broker-pushed `X-Nexus-Delegated-Actor`)
         over TLS 1.3 SPIFFE X.509-SVID mTLS to a local mock `core.gateway` (`/v1/{hosted,self-hosted}/responses`
         with token metering + stripped auth headers, and `/v1/{hosted,self-hosted}/systemone` absent/available).
  4. Probe config validation (`probe.desktop.example.yaml` + fail-closed invalid configs) and planted-fault detection
     (unauthorized Stream leakage on Connect Portal, missing COEP/external asset URL on `/desktop/`, unstripped
     Authorization header on gateway) proving zero false passes.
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
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from jsonschema import Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_DIR = REPO_ROOT / "deploy" / "sample-terminal"
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
SCHEMAS_DIR = REPO_ROOT / "schemas"
CHARTS_DIR = REPO_ROOT / "charts"
DESKTOP_PROBE_EXAMPLE_YAML = REPO_ROOT / "harness" / "probes" / "terminal" / "probe.desktop.example.yaml"

if str(WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator, compute_owner_sub_hash  # noqa: E402
from broker import TerminalBroker  # noqa: E402
from desktop.delegated_actor import DELEGATED_ACTOR_HEADER, CachedDelegatedActorHolder  # noqa: E402
from desktop.gateway_bridge import GatewayControlServer, SpiffeGatewayForwarder  # noqa: E402
from k8s_backend import (  # noqa: E402
    KubernetesWarmPoolBackend,
    SessionPodConfig,
    audit_warm_pod_security,
    build_warm_pod_manifest,
)
from session_agent import SessionAgentServer  # noqa: E402

from harness.probes.terminal import desktop_probe as desktop_probe_mod  # noqa: E402
from harness.probes.terminal.desktop_probe import run_desktop_probe  # noqa: E402
from harness.probes.terminal.probe import (  # noqa: E402
    TerminalProbeConfig,
    UserCredentialSpec,
    load_probe_config,
)

BUILT_DESKTOP_DIGEST = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
BUILT_DESKTOP_IMAGE = (
    f"registry.example.invalid/spiegel/nexus-workspaces/desktop-workbench:"
    f"3.15.2-alpine3.24@{BUILT_DESKTOP_DIGEST}"
)
SPIFFE_HELPER_IMAGE = (
    "registry.example.invalid/spiegel/spiffe/spiffe-helper:"
    "0.12.3@sha256:58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f"
)
DELEGATED_ACTOR_KEY_SECRET = "terminal-delegated-actor-key"
OAUTH2_PROXY_IMAGE = (
    "registry.example.invalid/mirror/oauth2-proxy/oauth2-proxy:"
    "v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048"
)
CONNECT_PORTAL_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STREAM_NAME = "desktop-sample"
UNAUTH_STREAM_NAME = "restricted-other"
TRUST_DOMAIN = "trust.example.invalid"
ALLOWED_GIT_HOST = "git.example.invalid"
EXPECTED_GIT_REPO = "sample-factory/desktop-sample"
STREAM_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/stream/{STREAM_NAME}"
ATTACH_SKIP_AUTH_RE = re.compile(r"^/terminal/ws/attach/[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


def _sample_kernel_installation_dict() -> dict[str, Any]:
    """Builds a W7-clean kernel-enabled installation declaration matching `deploy/sample-terminal/`."""
    return {
        "schema": "workspaces/v1",
        "installation": {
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
            "core": {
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
                "trustDomain": TRUST_DOMAIN,
                "kernelSpiffeId": f"spiffe://{TRUST_DOMAIN}/core/kernel",
                "controllerSpiffeId": f"spiffe://{TRUST_DOMAIN}/core/workspace-controller",
                "spiffeTrustBundleConfigMap": "trust-root/spire-bundle",
                "metricsQuery": "https://metrics.example.invalid/api/v1/query",
                "usageKinds": {
                    "cpu": {"name": "host_cpu_mcpu_s", "unit": "mcpu-s"},
                    "memory": {"name": "host_mem_mib_s", "unit": "mib-s"},
                    "storage": {"name": "host_vol_gib_h", "unit": "gib-h"},
                    "ownNode": {"name": "host_node_s", "unit": "node-s"},
                },
            },
        },
    }


def _helm_template_docs(
    chart_dir: Path,
    values_files: list[Path],
    *,
    set_args: list[str] | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    cmd = ["helm", "template", "desktop-sample-check", str(chart_dir)]
    for vf in values_files:
        cmd.extend(["-f", str(vf)])
    for s in set_args or []:
        cmd.extend(["--set", s])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return proc.returncode, [], proc.stderr
    docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
    return 0, docs, proc.stderr


def _find_openssl() -> str:
    candidate = shutil.which("openssl")
    if candidate and Path(candidate).is_file():
        return candidate
    raise RuntimeError("openssl binary is required for offline TLS 1.3 SPIFFE mTLS tests")


def _generate_spiffe_pki(tmp_dir: Path, *, spiffe_uri: str) -> dict[str, Path]:
    openssl = _find_openssl()
    ca_key = tmp_dir / "ca.key"
    ca_cert = tmp_dir / "bundle.pem"
    srv_key = tmp_dir / "gateway.key"
    srv_csr = tmp_dir / "gateway.csr"
    srv_cert = tmp_dir / "gateway.pem"
    srv_ext = tmp_dir / "gateway.ext"
    svid_key = tmp_dir / "svid_key.pem"
    svid_csr = tmp_dir / "svid.csr"
    svid_cert = tmp_dir / "svid.pem"
    svid_ext = tmp_dir / "svid.ext"

    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "1",
            "-subj",
            "/CN=nexus-e2e-spiffe-ca",
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            openssl,
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=gateway.example.invalid",
        ],
        check=True,
        capture_output=True,
    )
    srv_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:gateway.example.invalid,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-set_serial",
            "0x2001",
            "-out",
            str(srv_cert),
            "-days",
            "1",
            "-extfile",
            str(srv_ext),
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            openssl,
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(svid_key),
            "-out",
            str(svid_csr),
            "-subj",
            "/CN=stream-svid",
        ],
        check=True,
        capture_output=True,
    )
    svid_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        f"subjectAltName=URI:{spiffe_uri}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(svid_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-set_serial",
            "0x2002",
            "-out",
            str(svid_cert),
            "-days",
            "1",
            "-extfile",
            str(svid_ext),
        ],
        check=True,
        capture_output=True,
    )
    return {
        "ca_cert": ca_cert,
        "srv_key": srv_key,
        "srv_cert": srv_cert,
        "svid_cert": svid_cert,
        "svid_key": svid_key,
    }


def _parse_cookies(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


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


async def _read_http(reader: asyncio.StreamReader) -> tuple[str, str, list[tuple[str, str]], dict[str, str], bytes] | None:
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
    except Exception:  # noqa: BLE001
        return None
    lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
    if not lines:
        return None
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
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
    return method, raw_target, raw_headers, lower, body


class _MockKeycloakSsoIdp:
    """Shared loopback Keycloak IdP issuing `KEYCLOAK_IDENTITY` SSO cookies for Silent SSO across portals."""

    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self._sso_sessions: dict[str, str] = {}
        self.auth_codes: dict[str, str] = {}
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self.login_form_serves: int = 0
        self.silent_sso_grants: int = 0

    @property
    def origin(self) -> str:
        return f"http://localhost:{self.bound_port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http(reader)
            if req is None:
                return
            method, raw_target, _raw_hdrs, lower, body = req
            parsed = urlsplit(raw_target)
            query = parse_qs(parsed.query)
            cookies = _parse_cookies(lower.get("cookie", ""))

            if parsed.path != "/realms/sample-factory/protocol/openid-connect/auth":
                await _send_http(writer, 404, "Not Found", b"not found")
                return

            state = (query.get("state") or [""])[0]
            redirect_uri = (query.get("redirect_uri") or [""])[0]

            if method == "GET":
                sso_tok = cookies.get("KEYCLOAK_IDENTITY", "")
                sso_user = self._sso_sessions.get(sso_tok)
                if sso_user is not None:
                    # Existing Keycloak SSO cookie -> Silent SSO straight to callback (ZERO login form!).
                    self.silent_sso_grants += 1
                    code = f"code-{secrets.token_hex(8)}"
                    self.auth_codes[code] = sso_user
                    cb_loc = f"{redirect_uri}?{urlencode({'code': code, 'state': state})}"
                    await _send_http(writer, 302, "Found", extra_headers=[f"Location: {cb_loc}"])
                    return

                self.login_form_serves += 1
                action_q = urlencode({"state": state, "redirect_uri": redirect_uri})
                action_url = f"{self.origin}/realms/sample-factory/protocol/openid-connect/auth?{action_q}"
                page = (
                    "<!DOCTYPE html><html><body>"
                    f'<form id="kc-form-login" method="POST" action="{html.escape(action_url, quote=True)}">'
                    '<input name="username"><input name="password" type="password">'
                    "</form></body></html>"
                ).encode("utf-8")
                await _send_http(
                    writer,
                    200,
                    "OK",
                    page,
                    content_type="text/html; charset=utf-8",
                    extra_headers=["Set-Cookie: AUTH_SESSION_ID=kc-auth-1; HttpOnly; Path=/"],
                )
                return

            if method == "POST":
                form = parse_qs(body.decode("utf-8", errors="replace"))
                uname = (form.get("username") or [""])[0]
                pw = (form.get("password") or [""])[0]
                urec = self.users.get(uname)
                if urec is None or urec["password"] != pw:
                    await _send_http(writer, 401, "Unauthorized", b"invalid credentials")
                    return
                sso_tok = f"kc-sso-{secrets.token_hex(12)}"
                self._sso_sessions[sso_tok] = uname
                code = f"code-{secrets.token_hex(8)}"
                self.auth_codes[code] = uname
                cb_loc = f"{redirect_uri}?{urlencode({'code': code, 'state': state})}"
                await _send_http(
                    writer,
                    302,
                    "Found",
                    extra_headers=[
                        f"Set-Cookie: KEYCLOAK_IDENTITY={sso_tok}; HttpOnly; SameSite=Lax; Path=/",
                        f"Location: {cb_loc}",
                    ],
                )
                return
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class _MockConnectPortalServer:
    """Loopback upfront Connect Portal matching `controller/crates/workspace-controller/src/connect/html.rs`."""

    def __init__(
        self,
        *,
        idp: _MockKeycloakSsoIdp,
        users: dict[str, dict[str, Any]],
        stream_origin_fn: Any,
        plant_leak_unauthorized_stream: bool = False,
        plant_leak_password: bool = False,
    ) -> None:
        self.idp = idp
        self.users = users
        self.stream_origin_fn = stream_origin_fn
        self.plant_leak_unauthorized_stream = plant_leak_unauthorized_stream
        self.plant_leak_password = plant_leak_password
        self._csrf_states: dict[str, str] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.bound_port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def _render_portal_html(self, user_rec: dict[str, Any]) -> bytes:
        stream_origin = self.stream_origin_fn()
        desk_href = f"{stream_origin}/desktop/"
        term_href = f"{stream_origin}/terminal/"
        uname = html.escape(str(user_rec["username"]))
        extra_leak = ""
        if self.plant_leak_unauthorized_stream:
            extra_leak += (
                f'<article class="mb-karte stream-card" data-stream="{UNAUTH_STREAM_NAME}">'
                f"<h3>{UNAUTH_STREAM_NAME}</h3></article>"
            )
        if self.plant_leak_password:
            extra_leak += f"<!-- leaked:{html.escape(str(user_rec['password']))} -->"
        page = (
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>Accessible Workspaces</title></head><body>"
            f"<header><details><summary>{uname}</summary></details></header>"
            "<main><h2>Accessible Workspaces</h2><div class=\"stream-grid\">"
            f'<article class="mb-karte stream-card" data-stream="{STREAM_NAME}">'
            f'<div class="card-head"><h3 class="stream-name">{STREAM_NAME}</h3>'
            '<span class="fx-chip" data-tone="accent">desktop: hybrid</span>'
            '<span class="fx-chip">codexMode: pod</span>'
            '<span class="fx-chip">storage: persistent (10Gi)</span></div>'
            '<div class="hero-actions"><div class="hero-list">'
            f'<a class="fx-btn app-launch desktop-launch" data-variant="primary" href="{html.escape(desk_href, quote=True)}" '
            'target="_blank" rel="noopener noreferrer">Open Desktop <code class="fx-code">/desktop/</code> &nearr;</a>'
            f'<a class="fx-btn app-launch terminal-launch" href="{html.escape(term_href, quote=True)}" '
            'target="_blank" rel="noopener noreferrer">Open Terminal <code class="fx-code">/terminal/</code> &nearr;</a>'
            "</div></div></article>"
            f"{extra_leak}"
            "</div></main></body></html>"
        )
        return page.encode("utf-8")

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http(reader)
            if req is None:
                return
            method, raw_target, _raw_hdrs, lower, _body = req
            parsed = urlsplit(raw_target)
            path = parsed.path
            query = parse_qs(parsed.query)
            cookies = _parse_cookies(lower.get("cookie", ""))

            if path == "/oauth2/start":
                rd = (query.get("rd") or ["/"])[0]
                state = f"cst-{secrets.token_hex(8)}"
                csrf_val = f"ccsrf-{secrets.token_hex(8)}"
                self._csrf_states[state] = f"{csrf_val}|{rd}"
                auth_q = urlencode(
                    {
                        "client_id": "workspace-connect",
                        "response_type": "code",
                        "redirect_uri": f"{self.origin}/oauth2/callback",
                        "state": state,
                    }
                )
                loc = f"{self.idp.origin}/realms/sample-factory/protocol/openid-connect/auth?{auth_q}"
                await _send_http(
                    writer,
                    302,
                    "Found",
                    extra_headers=[
                        f"Set-Cookie: __Host-ws_connect_csrf={csrf_val}; HttpOnly; SameSite=Lax; Path=/",
                        f"Location: {loc}",
                    ],
                )
                return

            if path == "/oauth2/callback":
                code = (query.get("code") or [""])[0]
                state = (query.get("state") or [""])[0]
                saved = self._csrf_states.pop(state, None)
                if not saved or "|" not in saved:
                    await _send_http(writer, 403, "Forbidden", b"missing state")
                    return
                expected_csrf, rd = saved.split("|", 1)
                if cookies.get("__Host-ws_connect_csrf") != expected_csrf:
                    await _send_http(writer, 403, "Forbidden", b"csrf mismatch")
                    return
                uname = self.idp.auth_codes.pop(code, None)
                if not uname or uname not in self.users:
                    await _send_http(writer, 401, "Unauthorized", b"invalid code")
                    return
                tok = f"csess-{secrets.token_hex(12)}"
                self._sessions[tok] = self.users[uname]
                await _send_http(
                    writer,
                    302,
                    "Found",
                    extra_headers=[
                        "Set-Cookie: __Host-ws_connect_csrf=; Max-Age=0; Path=/",
                        f"Set-Cookie: __Host-ws_connect={tok}; HttpOnly; SameSite=Lax; Path=/",
                        f"Location: {rd}",
                    ],
                )
                return

            user_rec = self._sessions.get(cookies.get("__Host-ws_connect", ""))
            if user_rec is None:
                start_loc = f"/oauth2/start?rd={quote(raw_target, safe='/')}"
                await _send_http(writer, 302, "Found", extra_headers=[f"Location: {start_loc}"])
                return

            sec_hdrs = [
                f"Content-Security-Policy: {CONNECT_PORTAL_CSP}",
                "X-Frame-Options: DENY",
                "X-Content-Type-Options: nosniff",
                "Referrer-Policy: no-referrer",
                "Cache-Control: no-store",
                "Pragma: no-cache",
            ]
            if method == "GET" and path == "/":
                await _send_http(
                    writer,
                    200,
                    "OK",
                    self._render_portal_html(user_rec),
                    content_type="text/html; charset=utf-8",
                    extra_headers=sec_hdrs,
                )
                return

            if method == "GET" and path.startswith("/kubeconfig/"):
                req_stream = path[len("/kubeconfig/") :]
                if req_stream != STREAM_NAME:
                    await _send_http(writer, 404, "Not Found", b"not found", extra_headers=sec_hdrs)
                    return
                await _send_http(writer, 200, "OK", b"apiVersion: v1\nkind: Config\n", extra_headers=sec_hdrs)
                return

            await _send_http(writer, 404, "Not Found", b"not found", extra_headers=sec_hdrs)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class _MockStreamAppsLoginProxy:
    """Loopback Stream `apps-login` reverse proxy sharing Keycloak SSO IdP + forwarding `/desktop/` & `/terminal/`."""

    def __init__(
        self,
        *,
        idp: _MockKeycloakSsoIdp,
        upstream_host: str,
        upstream_port: int,
        users: dict[str, dict[str, Any]],
        plant_strip_coep: bool = False,
    ) -> None:
        self.idp = idp
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.users = users
        self.plant_strip_coep = plant_strip_coep
        self._csrf_states: dict[str, str] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.bound_port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _proxy(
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

            raw_resp = await up_r.read()
            if self.plant_strip_coep and b"\r\n\r\n" in raw_resp:
                head_b, body_b = raw_resp.split(b"\r\n\r\n", 1)
                kept_lines = [
                    ln
                    for ln in head_b.decode("iso-8859-1").split("\r\n")
                    if not ln.lower().startswith("cross-origin-embedder-policy:")
                ]
                raw_resp = ("\r\n".join(kept_lines) + "\r\n\r\n").encode("iso-8859-1") + body_b
            writer.write(raw_resp)
            await writer.drain()
        finally:
            try:
                up_w.close()
                await up_w.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await _read_http(reader)
            if req is None:
                return
            method, raw_target, raw_headers, lower, body = req
            parsed = urlsplit(raw_target)
            path = parsed.path
            query = parse_qs(parsed.query)
            cookies = _parse_cookies(lower.get("cookie", ""))

            if path == "/oauth2/start":
                rd = (query.get("rd") or ["/desktop/"])[0]
                state = f"ast-{secrets.token_hex(8)}"
                csrf_val = f"acsrf-{secrets.token_hex(8)}"
                self._csrf_states[state] = f"{csrf_val}|{rd}"
                auth_q = urlencode(
                    {
                        "client_id": f"stream-{STREAM_NAME}-apps",
                        "response_type": "code",
                        "redirect_uri": f"{self.origin}/oauth2/callback",
                        "state": state,
                    }
                )
                loc = f"{self.idp.origin}/realms/sample-factory/protocol/openid-connect/auth?{auth_q}"
                await _send_http(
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
                    await _send_http(writer, 403, "Forbidden", b"missing state")
                    return
                expected_csrf, rd = saved.split("|", 1)
                if cookies.get("__Host-ws_app_csrf") != expected_csrf:
                    await _send_http(writer, 403, "Forbidden", b"csrf mismatch")
                    return
                uname = self.idp.auth_codes.pop(code, None)
                if not uname or uname not in self.users:
                    await _send_http(writer, 401, "Unauthorized", b"invalid code")
                    return
                sess_tok = f"asess-{secrets.token_hex(12)}"
                self._sessions[sess_tok] = self.users[uname]
                await _send_http(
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

            strip_names = {
                "x-forwarded-user",
                "x-forwarded-email",
                "x-forwarded-groups",
                "x-forwarded-preferred-username",
                "x-forwarded-access-token",
                "x-forwarded-uri",
                "x-original-url",
            }
            if method == "GET" and ATTACH_SKIP_AUTH_RE.fullmatch(path):
                fwd = [(k, v) for k, v in raw_headers if k.lower() not in strip_names]
                is_ws = lower.get("upgrade", "").lower() == "websocket"
                await self._proxy(reader, writer, method, raw_target, fwd, body, is_ws)
                return

            user_rec = self._sessions.get(cookies.get("__Host-ws_app", ""))
            if user_rec is None:
                start_loc = f"/oauth2/start?rd={quote(raw_target, safe='/')}"
                await _send_http(writer, 302, "Found", extra_headers=[f"Location: {start_loc}"])
                return

            if not (path.startswith("/desktop") or path.startswith("/terminal")):
                await _send_http(writer, 404, "Not Found", b"not found")
                return

            fwd = [(k, v) for k, v in raw_headers if k.lower() not in strip_names]
            fwd.extend(
                [
                    ("X-Forwarded-User", user_rec["sub"]),
                    ("X-Forwarded-Preferred-Username", user_rec["username"]),
                    ("X-Forwarded-Email", user_rec["email"]),
                    ("X-Forwarded-Groups", ",".join(user_rec["groups"])),
                ]
            )
            is_ws = lower.get("upgrade", "").lower() == "websocket"
            await self._proxy(reader, writer, method, raw_target, fwd, body, is_ws)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class _MockCoreGatewayTlsServer:
    """Local TLS 1.3 SPIFFE X.509-SVID mTLS mock `core.gateway` (`/v1/hosted/responses`, absent SystemOne)."""

    def __init__(
        self,
        *,
        server_cert: Path,
        server_key: Path,
        trust_bundle: Path,
        plant_report_auth_leaked: bool = False,
        plant_systemone_available: bool = False,
    ) -> None:
        self.plant_report_auth_leaked = plant_report_auth_leaked
        self.plant_systemone_available = plant_systemone_available
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
        self._ctx.load_verify_locations(cafile=str(trust_bundle))
        self._ctx.verify_mode = ssl.CERT_REQUIRED
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self.received_calls: list[dict[str, Any]] = []

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=self._ctx)
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            peer_cert = ssl_obj.getpeercert() if ssl_obj is not None else {}
            sans = peer_cert.get("subjectAltName") or ()
            spiffe_uris = [val for kind, val in sans if kind == "URI"]
            observed_spiffe = spiffe_uris[0] if spiffe_uris else ""

            req = await _read_http(reader)
            if req is None:
                return
            method, raw_target, _raw_hdrs, lower, body = req
            path = urlsplit(raw_target).path
            self.received_calls.append(
                {
                    "method": method,
                    "path": path,
                    "spiffe": observed_spiffe,
                    "had_authorization": "authorization" in lower,
                    "had_api_key": "x-api-key" in lower,
                    "delegated_actor": lower.get(DELEGATED_ACTOR_HEADER.lower(), ""),
                }
            )

            if path in ("/v1/hosted/systemone", "/v1/self-hosted/systemone"):
                if self.plant_systemone_available:
                    await _send_http(
                        writer,
                        200,
                        "OK",
                        b'{"scores":{"tab":0.85,"pod":0.15}}',
                        content_type="application/json; charset=utf-8",
                    )
                    return
                # Simulate air-gapped/non-SystemOne installation -> 404 forces fail-safe `"pod"` without caching!
                await _send_http(
                    writer,
                    404,
                    "Not Found",
                    b'{"error":"systemone backend not configured"}',
                    content_type="application/json; charset=utf-8",
                )
                return

            if method == "POST" and path in ("/v1/hosted/responses", "/v1/self-hosted/responses"):
                payload = json.loads(body.decode("utf-8")) if body else {}
                resp_body = json.dumps(
                    {
                        "id": "resp-e2e-001",
                        "object": "response",
                        "model": payload.get("model", "sample-responses-model"),
                        "output_text": "zero-key-responses-ok",
                        "usage": {"input_tokens": 18, "cached_input_tokens": 0, "output_tokens": 12},
                        "observed_spiffe": observed_spiffe,
                        "had_authorization": True if self.plant_report_auth_leaked else ("authorization" in lower),
                        "had_api_key": "x-api-key" in lower,
                        "observed_delegated_actor": lower.get(DELEGATED_ACTOR_HEADER.lower(), ""),
                    }
                ).encode("utf-8")
                await _send_http(
                    writer,
                    200,
                    "OK",
                    resp_body,
                    content_type="application/json; charset=utf-8",
                )
                return

            await _send_http(writer, 404, "Not Found", b'{"error":"not found"}', content_type="application/json")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class TestSampleDesktopManifestsAndHelmParity(unittest.TestCase):
    """Validates `deploy/sample-terminal/` desktop declarations and values against schema, `check`, and Helm."""

    def test_sample_desktop_stream_passes_schema_controller_check_boundary_and_vcluster(self) -> None:
        stream_schema = json.loads((SCHEMAS_DIR / "stream.schema.json").read_text(encoding="utf-8"))
        validator = Draft202012Validator(stream_schema)

        stream_path = DEPLOY_DIR / "stream-desktop-sample.yaml"
        stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
        self.assertEqual(list(validator.iter_errors(stream_doc)), [])

        st = stream_doc["stream"]
        self.assertEqual(st["name"], STREAM_NAME)
        self.assertEqual(st["runtime"], "sandboxed")
        self.assertIs(st["usesKernel"], True)
        self.assertEqual(st["access"], "gitops")
        desk = st["terminal"]["desktop"]
        self.assertIs(desk["enabled"], True)
        self.assertEqual(desk["path"], "/desktop/")
        self.assertEqual(desk["codexMode"], "pod")
        self.assertEqual(desk["storageMode"], "ephemeral")
        self.assertEqual(desk["routingJudge"], "table-only")
        self.assertEqual(desk["workVolume"], {"mode": "persistent-per-user", "size": "10Gi"})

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
            self.assertEqual(build_res.returncode, 0, f"failed to build workspace-controller: {build_res.stderr}")

        with tempfile.TemporaryDirectory(prefix="ws-ux4e-decl-") as td:
            tmp = Path(td)
            base_dir = tmp / "base"
            head_dir = tmp / "head"
            base_dir.mkdir()
            (head_dir / "streams").mkdir(parents=True)

            inst_file = head_dir / "installation.yaml"
            inst_file.write_text(
                yaml.safe_dump(_sample_kernel_installation_dict(), sort_keys=False), encoding="utf-8"
            )
            (head_dir / "tombstones.yaml").write_text("schema: workspaces/v1\ntombstones: []\n", encoding="utf-8")
            stream_target = head_dir / "streams" / f"{STREAM_NAME}.yaml"
            shutil.copy2(stream_path, stream_target)

            # 1. Real `workspace-controller check` passes with 0 findings.
            chk = subprocess.run(
                [str(ctrl_bin), "check", "--base", str(base_dir), "--head", str(head_dir), "--format", "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, f"workspace-controller check failed:\n{chk.stdout}\n{chk.stderr}")
            report = json.loads(chk.stdout)
            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["findings"], [])

            # 2. `charts/boundary` renders desktop metadata in terminal-json, /desktop/ HTTPRoute rule, & upstream.
            rc_b, b_docs, err_b = _helm_template_docs(
                CHARTS_DIR / "boundary",
                [inst_file, stream_target],
                set_args=[f"loginProxyImage={OAUTH2_PROXY_IMAGE}"],
            )
            self.assertEqual(rc_b, 0, f"charts/boundary failed: {err_b}")
            by_kn = {(str(d["kind"]), str(d["metadata"]["name"])): d for d in b_docs}

            ns_obj = by_kn[("Namespace", f"stream-{STREAM_NAME}")]
            self.assertEqual(ns_obj["metadata"]["labels"]["workspace.example.invalid/terminal"], "true")
            term_ann = json.loads(ns_obj["metadata"]["annotations"]["workspace.example.invalid/terminal-json"])
            self.assertEqual(term_ann["path"], "/terminal/")
            self.assertEqual(term_ann["desktop"]["enabled"], True)
            self.assertEqual(term_ann["desktop"]["path"], "/desktop/")
            self.assertEqual(term_ann["desktop"]["codexMode"], "pod")
            self.assertEqual(term_ann["desktop"]["storageMode"], "ephemeral")
            self.assertEqual(term_ann["desktop"]["routingJudge"], "table-only")
            self.assertEqual(term_ann["desktop"]["workVolume"], {"mode": "persistent-per-user", "size": "10Gi"})

            dep = by_kn[("Deployment", "apps-login")]
            args = dep["spec"]["template"]["spec"]["containers"][0]["args"]
            self.assertIn(
                f"--upstream=http://app-terminal-broker.stream-{STREAM_NAME}.svc.cluster.local.:7681/desktop/",
                args,
            )
            route = by_kn[("HTTPRoute", "apps-login")]
            prefixes = [
                m["path"]["value"]
                for rule in route["spec"]["rules"]
                for m in (rule.get("matches") or [])
                if (m.get("path") or {}).get("type") == "PathPrefix"
            ]
            self.assertIn("/terminal/", prefixes)
            self.assertIn("/desktop/", prefixes)
            backend_rules = [r for r in route["spec"]["rules"] if r.get("backendRefs")]
            redirect_rules = [r for r in route["spec"]["rules"] if not r.get("backendRefs")]
            self.assertGreaterEqual(len(backend_rules), 3)
            for rule in backend_rules:
                removed = [
                    hdr
                    for flt in (rule.get("filters") or [])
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
                                    "path": {"type": "ReplaceFullPath", "replaceFullPath": "/desktop/"},
                                    "statusCode": 302,
                                },
                            }
                        ],
                    }
                ],
            )

            # Verify host-CNI desktop boundary allows TCP 18081 alongside 7682 between broker and sessions (#185).
            np_sess_in = by_kn[("NetworkPolicy", "allow-terminal-session-ingress")]
            sess_in_ports = {p["port"] for rule in np_sess_in["spec"]["ingress"] for p in (rule.get("ports") or [])}
            self.assertEqual(sess_in_ports, {7682, 18081})
            np_brk_out = by_kn[("NetworkPolicy", "allow-terminal-broker-to-sessions")]
            brk_out_ports = {p["port"] for rule in np_brk_out["spec"]["egress"] for p in (rule.get("ports") or [])}
            self.assertEqual(brk_out_ports, {7682, 18081})

            # 3. `charts/vcluster-values` replicates workbench/terminal-broker -> app-terminal-broker.
            rc_v, v_docs, err_v = _helm_template_docs(CHARTS_DIR / "vcluster-values", [inst_file, stream_target])
            self.assertEqual(rc_v, 0, f"charts/vcluster-values failed: {err_v}")
            self.assertIn(
                {"from": "workbench/terminal-broker", "to": "app-terminal-broker"},
                v_docs[0]["networking"]["replicateServices"]["toHost"],
            )

    def test_desktop_workbench_values_fail_closed_and_match_sample_stream(self) -> None:
        values_path = DEPLOY_DIR / "desktop-workbench-values.yaml"
        sample_stream = yaml.safe_load((DEPLOY_DIR / "stream-desktop-sample.yaml").read_text(encoding="utf-8"))[
            "stream"
        ]
        vals = yaml.safe_load(values_path.read_text(encoding="utf-8"))

        # 1. Bare values file leaves image.digest, desktop.gateway.{url,spiffeHelperImage,trustDomain,delegatedActorKeySecret}
        #    empty -> EACH MUST fail closed individually!
        rc_bare, _, err_bare = _helm_template_docs(CHARTS_DIR / "terminal-workbench", [values_path])
        self.assertNotEqual(rc_bare, 0, "desktop-workbench-values.yaml without image.digest must fail closed")
        self.assertIn("image.digest", err_bare)

        rc_no_gw_url, _, err_no_gw_url = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=[f"image.digest={BUILT_DESKTOP_DIGEST}"],
        )
        self.assertNotEqual(rc_no_gw_url, 0, "desktop-workbench-values.yaml without gateway.url must fail closed")
        self.assertIn("desktop.gateway.url", err_no_gw_url)

        gw_url_override = "https://gateway.workspace.svc.cluster.local:8080"
        rc_no_spiffe_img, _, err_no_spiffe_img = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=[f"image.digest={BUILT_DESKTOP_DIGEST}", f"desktop.gateway.url={gw_url_override}"],
        )
        self.assertNotEqual(
            rc_no_spiffe_img, 0, "desktop-workbench-values.yaml without gateway.spiffeHelperImage must fail closed"
        )
        self.assertIn("desktop.gateway.spiffeHelperImage", err_no_spiffe_img)

        rc_no_td, _, err_no_td = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=[
                f"image.digest={BUILT_DESKTOP_DIGEST}",
                f"desktop.gateway.url={gw_url_override}",
                f"desktop.gateway.spiffeHelperImage={SPIFFE_HELPER_IMAGE}",
            ],
        )
        self.assertNotEqual(rc_no_td, 0, "desktop-workbench-values.yaml without gateway.trustDomain must fail closed")
        self.assertIn("desktop.gateway.trustDomain", err_no_td)

        rc_no_actor_sec, _, err_no_actor_sec = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=[
                f"image.digest={BUILT_DESKTOP_DIGEST}",
                f"desktop.gateway.url={gw_url_override}",
                f"desktop.gateway.spiffeHelperImage={SPIFFE_HELPER_IMAGE}",
                f"desktop.gateway.trustDomain={TRUST_DOMAIN}",
            ],
        )
        self.assertNotEqual(
            rc_no_actor_sec,
            0,
            "desktop-workbench-values.yaml without gateway.delegatedActorKeySecret must fail closed",
        )
        self.assertIn("desktop.gateway.delegatedActorKeySecret", err_no_actor_sec)

        # 2. Supplying real digest + gateway url/spiffeHelperImage/trustDomain/delegatedActorKeySecret + git host passes!
        required_sets = [
            f"image.digest={BUILT_DESKTOP_DIGEST}",
            f"desktop.gateway.url={gw_url_override}",
            f"desktop.gateway.spiffeHelperImage={SPIFFE_HELPER_IMAGE}",
            f"desktop.gateway.trustDomain={TRUST_DOMAIN}",
            f"desktop.gateway.delegatedActorKeySecret={DELEGATED_ACTOR_KEY_SECRET}",
            f"desktop.git.allowedHost={ALLOWED_GIT_HOST}",
        ]
        lint_cmd = ["helm", "lint", str(CHARTS_DIR / "terminal-workbench"), "-f", str(values_path)]
        for s in required_sets:
            lint_cmd.extend(["--set", s])
        lint_proc = subprocess.run(lint_cmd, capture_output=True, text=True, check=False)
        self.assertEqual(lint_proc.returncode, 0, f"helm lint failed: {lint_proc.stdout}\n{lint_proc.stderr}")

        rc_ok, docs, err_ok = _helm_template_docs(
            CHARTS_DIR / "terminal-workbench",
            [values_path],
            set_args=required_sets,
        )
        self.assertEqual(rc_ok, 0, f"helm template failed: {err_ok}")
        by_kn = {(str(d["kind"]), str(d["metadata"]["name"])): d for d in docs}

        # Verify 1-to-1 parity with stream-desktop-sample.yaml
        st_term = sample_stream["terminal"]
        st_desk = st_term["desktop"]
        self.assertEqual(vals["streamName"], sample_stream["name"])
        self.assertEqual(vals["broker"]["replicas"], 1)
        self.assertIs(vals["devLogin"], False)
        self.assertEqual(vals["sessionPod"]["runtimeClassName"], "kata")
        self.assertEqual(vals["terminal"]["maxSessionsPerUser"], 1)
        self.assertEqual(vals["terminal"]["warmPoolSize"], 0)
        self.assertEqual(vals["desktop"]["workVolume"]["storageClassName"], "")

        # Verify spiffe-helper ConfigMap & broker delegated-actor key Secret mount are rendered.
        self.assertIn(("ConfigMap", "terminal-spiffe-helper"), by_kn)
        broker_dep = by_kn[("Deployment", "terminal-broker")]
        broker_vols = {v["name"]: v for v in broker_dep["spec"]["template"]["spec"].get("volumes") or []}
        self.assertEqual(
            broker_vols["delegated-actor-key"]["secret"]["secretName"],
            DELEGATED_ACTOR_KEY_SECRET,
        )

        cm = by_kn[("ConfigMap", "terminal-broker-config")]
        cfg = json.loads(cm["data"]["config.json"])
        self.assertEqual(cfg["namespace"], st_term["namespace"])
        self.assertEqual(cfg["service"], st_term["service"])
        self.assertEqual(cfg["port"], st_term["port"])
        self.assertEqual(cfg["path"], st_term["path"])
        self.assertEqual(cfg["roles"], st_term["roles"])
        self.assertEqual(cfg["maxSessionsPerUser"], st_term["maxSessionsPerUser"])
        self.assertEqual(cfg["warmPoolSize"], st_term["warmPoolSize"])
        self.assertEqual(cfg["desktop"]["enabled"], True)
        self.assertEqual(cfg["desktop"]["path"], st_desk["path"])
        self.assertEqual(cfg["desktop"]["codexMode"], st_desk["codexMode"])
        self.assertEqual(cfg["desktop"]["storageMode"], st_desk["storageMode"])
        self.assertEqual(cfg["desktop"]["routingJudge"], st_desk["routingJudge"])
        self.assertEqual(cfg["desktop"]["workVolume"]["mode"], st_desk["workVolume"]["mode"])
        self.assertEqual(cfg["desktop"]["workVolume"]["size"], st_desk["workVolume"]["size"])
        self.assertEqual(cfg["desktop"]["gateway"]["enabled"], True)
        self.assertEqual(cfg["desktop"]["gateway"]["url"], gw_url_override)
        self.assertEqual(cfg["desktop"]["gateway"]["spiffeHelperImage"], SPIFFE_HELPER_IMAGE)
        self.assertEqual(cfg["desktop"]["gateway"]["controlPort"], 18081)
        self.assertEqual(cfg["desktop"]["git"]["allowedHost"], ALLOWED_GIT_HOST)

        # Verify narrow namespace-scoped PVC RBAC (`get`, `create`, `delete` — NO `list`) strictly in `workbench`.
        role = by_kn[("Role", "terminal-broker-warm-pool")]
        self.assertEqual(role["metadata"]["namespace"], "workbench")
        pvc_rules = [r for r in role["rules"] if "persistentvolumeclaims" in (r.get("resources") or [])]
        self.assertEqual(len(pvc_rules), 1)
        self.assertEqual(set(pvc_rules[0]["verbs"]), {"get", "create", "delete"})

        # Verify ConfigMap -> SessionPodConfig -> build_warm_pod_manifest passes restricted-PSS & sidecar audit!
        pod_cfg = SessionPodConfig.from_config_dict(cfg)
        manifest = build_warm_pod_manifest(
            pod_name="term-warm-desk01",
            namespace=cfg["namespace"],
            secret_name="term-warm-desk01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg["labelPrefix"],
            gateway_control_secret_name="term-warm-desk01-gw-secret",
        )
        manifest["metadata"]["uid"] = "uid-desk-01"
        manifest["status"] = {
            "phase": "Running",
            "podIP": "127.0.0.1",
            "conditions": [{"type": "Ready", "status": "True"}],
        }
        self.assertEqual(
            audit_warm_pod_security(
                manifest,
                cfg["labelPrefix"],
                expected_image=BUILT_DESKTOP_IMAGE,
                expected_spiffe_helper_image=SPIFFE_HELPER_IMAGE,
                expected_uid="uid-desk-01",
            ),
            [],
        )
        self.assertEqual(manifest["spec"]["runtimeClassName"], "kata")


class TestPushDesktopArtifactsHelper(unittest.TestCase):
    """Validates `push-terminal-artifacts.sh --flavor desktop` and offline bundle SHA-256 verification."""

    SCRIPT = DEPLOY_DIR / "push-terminal-artifacts.sh"
    BUILD_SCRIPT = WORKBENCH_DIR / "build-image.sh"

    def test_desktop_flavor_dry_run_and_offline_bundle_verification(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(self.SCRIPT),
                "--registry",
                "https://registry.example.invalid/",
                "--flavor",
                "desktop",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"desktop dry-run failed: {proc.stderr}")
        self.assertIn("dry-run: flavor=desktop", proc.stdout)
        self.assertIn("TERMINAL_WORKBENCH_FLAVOR=desktop", proc.stdout)
        self.assertIn("TERMINAL_WORKBENCH_PLATFORMS=linux/amd64,linux/arm64", proc.stdout)
        self.assertIn("registry.example.invalid/spiegel/nexus-workspaces/desktop-workbench:", proc.stdout)
        self.assertIn("charts/terminal-workbench/ci/desktop-values.yaml", proc.stdout)
        self.assertIn("charts/terminal-workbench/ci/desktop-gateway-pvc-values.yaml", proc.stdout)

        # R1-M2: Relative --bundle-dir must be canonicalized to an absolute path cleanly!
        proc_bundle = subprocess.run(
            [
                "bash",
                str(self.SCRIPT),
                "--registry",
                "registry.example.invalid",
                "--flavor",
                "desktop",
                "--bundle-dir",
                "tools/terminal-workbench/desktop/static",
                "--dry-run",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_bundle.returncode, 0, proc_bundle.stderr)
        expected_abs = str((WORKBENCH_DIR / "desktop" / "static").resolve())
        self.assertIn(f"DESKTOP_ASSET_BUNDLE_DIR={expected_abs}", proc_bundle.stdout)

        # R1-M2: Ambient DESKTOP_ASSET_BUNDLE_DIR must be ignored when building --flavor terminal!
        ambient_env = dict(os.environ)
        ambient_env["DESKTOP_ASSET_BUNDLE_DIR"] = expected_abs
        proc_term_ambient = subprocess.run(
            [
                "bash",
                str(self.SCRIPT),
                "--registry",
                "registry.example.invalid",
                "--flavor",
                "terminal",
                "--dry-run",
            ],
            env=ambient_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_term_ambient.returncode, 0, proc_term_ambient.stderr)
        self.assertNotIn("DESKTOP_ASSET_BUNDLE_DIR=", proc_term_ambient.stdout)

        proc_verify = subprocess.run(
            ["sh", str(self.BUILD_SCRIPT), "--desktop", "--verify-bundle-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_verify.returncode, 0, f"verify-bundle-only failed: {proc_verify.stderr}")
        self.assertIn("verified", proc_verify.stdout)

    def test_invalid_desktop_flavor_and_bundle_flags_fail_closed(self) -> None:
        bad_invocations = (
            ["--registry", "registry.example.invalid", "--flavor", "invalid", "--dry-run"],
            [
                "--registry",
                "registry.example.invalid",
                "--flavor",
                "terminal",
                "--bundle-dir",
                str(WORKBENCH_DIR / "desktop" / "static"),
                "--dry-run",
            ],
            ["--registry", "registry.example.invalid", "--flavor", "desktop", "--bundle-dir", "../escape", "--dry-run"],
            [
                "--registry",
                "registry.example.invalid",
                "--flavor",
                "desktop",
                "--bundle-dir",
                "/nonexistent-bundle-dir-4e",
                "--dry-run",
            ],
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


class TestDesktopProbeConfigValidation(unittest.TestCase):
    """Validates `probe.desktop.example.yaml` and fail-closed config rejection."""

    def test_desktop_example_config_validates_via_api_and_cli(self) -> None:
        # R1-H4: Loading a config with desktopUrl WITHOUT --desktop / force_desktop=True MUST stay in terminal mode!
        cfg_term_mode = load_probe_config(DESKTOP_PROBE_EXAMPLE_YAML, force_desktop=False)
        self.assertFalse(cfg_term_mode.desktop_enabled)

        cfg = load_probe_config(DESKTOP_PROBE_EXAMPLE_YAML, force_desktop=True)
        self.assertTrue(cfg.desktop_enabled)
        self.assertEqual(cfg.connect_url, "https://connect.streams.example.invalid/")
        self.assertEqual(cfg.desktop_url, "https://desktop-sample.apps.example.invalid/desktop/")
        self.assertEqual(cfg.stream_name, STREAM_NAME)
        self.assertEqual(cfg.expected_storage_mode, "ephemeral")
        self.assertEqual(cfg.expected_work_volume_mode, "persistent-per-user")
        self.assertEqual(cfg.expected_codex_mode, "pod")
        self.assertEqual(cfg.expected_routing_judge, "table-only")
        self.assertEqual(cfg.expected_systemone_state, "absent")
        self.assertEqual(cfg.expected_route_tier, "hosted")
        self.assertEqual(cfg.responses_model, "sample-responses-model")
        self.assertEqual(cfg.expected_git_host, ALLOWED_GIT_HOST)
        self.assertEqual(cfg.spiffe_trust_domain, TRUST_DOMAIN)
        self.assertEqual(cfg.expected_warm_pool_size, 0)
        self.assertIs(cfg.wipe_test_pvcs_on_cleanup, False)
        self.assertIs(cfg.allow_skip_connect_portal, False)
        self.assertIs(cfg.allow_skip_in_pod_checks, False)

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "harness.probes.terminal",
                "validate-config",
                "--desktop",
                "--config",
                str(DESKTOP_PROBE_EXAMPLE_YAML),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["valid"])
        self.assertTrue(out["desktopEnabled"])
        self.assertEqual(out["desktopUrl"], cfg.desktop_url)
        self.assertEqual(out["connectUrl"], cfg.connect_url)

    def test_invalid_desktop_probe_configs_fail_closed(self) -> None:
        base = yaml.safe_load(DESKTOP_PROBE_EXAMPLE_YAML.read_text(encoding="utf-8"))
        bad_cases: list[tuple[str, Any]] = [
            ("root-desktop-url", lambda d: d.__setitem__("desktopUrl", "https://desktop-sample.apps.example.invalid/")),
            ("plaintext-connect", lambda d: d.__setitem__("connectUrl", "http://connect.streams.example.invalid/")),
            ("non-loopback-gateway", lambda d: d.__setitem__("gatewayLoopbackUrl", "https://gateway.example.invalid:8443")),
            ("non-loopback-git-cred", lambda d: d.__setitem__("gitCredentialEndpoint", "http://10.0.0.1:9999")),
            ("bad-storage-mode", lambda d: d.__setitem__("expectedStorageMode", "disk-local")),
            ("bad-work-vol-mode", lambda d: d.__setitem__("expectedWorkVolumeMode", "shared-rwx")),
            ("bad-agent-mode", lambda d: d.__setitem__("expectedCodexMode", "remote-saas")),
            ("bad-routing-judge", lambda d: d.__setitem__("expectedRoutingJudge", "external-api")),
            ("bad-systemone-state", lambda d: d.__setitem__("expectedSystemOneState", "maybe")),
            ("bad-route-tier", lambda d: d.__setitem__("expectedRouteTier", "external")),
            ("missing-ed25519-pub", lambda d: d.__setitem__("delegatedActorPublicKeyFile", "/nonexistent-pub-4e.pem")),
            ("missing-connect-url", lambda d: d.__setitem__("connectUrl", "")),
            ("top-level-secret", lambda d: d.__setitem__("hmacKey", "deadbeef")),
            ("non-bool-wipe-flag", lambda d: d.__setitem__("wipeTestPvcsOnCleanup", "true")),
            ("non-bool-skip-portal", lambda d: d.__setitem__("allowSkipConnectPortal", "true")),
            ("non-bool-skip-inpod", lambda d: d.__setitem__("allowSkipInPodChecks", "true")),
        ]
        with tempfile.TemporaryDirectory(prefix="ws-ux4e-cfg-") as td:
            for name, mut in bad_cases:
                with self.subTest(case=name):
                    doc = copy.deepcopy(base)
                    mut(doc)
                    p = Path(td) / f"{name}.yaml"
                    p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_probe_config(p, force_desktop=True)


class TestFullDesktopEndToEndAcceptanceProbe(unittest.TestCase):
    """Runs all 6 Hybrid Desktop E2E checks offline against the real full stack + planted-fault proofs."""

    def _run_desktop_probe_against_stack(
        self,
        *,
        plant_leak_unauthorized_stream: bool = False,
        plant_leak_password: bool = False,
        plant_strip_coep: bool = False,
        plant_report_auth_leaked: bool = False,
        plant_allow_external_wisp_target: bool = False,
        plant_cross_user_handover_bypass: bool = False,
        plant_systemone_available: bool = False,
        plant_disable_pod_control_push: bool = False,
        expected_route_tier: str = "hosted",
        expected_systemone_state: str = "absent",
        allow_skip_in_pod_checks: bool = False,
        probe_workbench_dir_override: Path | None = None,
    ) -> dict[str, Any]:
        label_prefix = "workspace.example.invalid"
        store_lock = threading.Lock()
        pods_store: dict[str, dict[str, Any]] = {}
        pod_get_polls: dict[str, int] = {}
        secrets_store: dict[str, dict[str, Any]] = {}
        pvcs_store: dict[str, dict[str, Any]] = {}
        live_agents: dict[str, SessionAgentServer] = {}
        live_gw_fwds: dict[str, SpiffeGatewayForwarder] = {}
        live_gw_ctrls: dict[str, GatewayControlServer] = {}
        uid_counter = 0
        pending_to_running_transitions = 0

        users = {
            "alice": {
                "sub": "oidc-sub-alice-desktop-01",
                "username": "alice",
                "email": "alice@example.invalid",
                "password": "synthetic-alice-desktop-pw",
                "groups": [f"/sample-factory/{STREAM_NAME}/developer"],
            },
            "bob": {
                "sub": "oidc-sub-bob-desktop-02",
                "username": "bob",
                "email": "bob@example.invalid",
                "password": "synthetic-bob-desktop-pw",
                "groups": [f"/sample-factory/{STREAM_NAME}/gitops"],
            },
        }
        actor_key = secrets.token_bytes(32)

        tmp_root = Path(tempfile.mkdtemp(prefix="ws-ux4e-e2e-"))
        try:
            pki = _generate_spiffe_pki(tmp_root, spiffe_uri=STREAM_SPIFFE_ID)

            async def _harness() -> dict[str, Any]:
                loop = asyncio.get_running_loop()
                work_root = tmp_root / "work-volumes"
                work_root.mkdir(parents=True, exist_ok=True)

                mock_gw = _MockCoreGatewayTlsServer(
                    server_cert=pki["srv_cert"],
                    server_key=pki["srv_key"],
                    trust_bundle=pki["ca_cert"],
                    plant_report_auth_leaked=plant_report_auth_leaked,
                    plant_systemone_available=plant_systemone_available,
                )
                await mock_gw.start()
                gw_upstream_url = f"https://127.0.0.1:{mock_gw.bound_port}"

                async def _spawn_agent(pod_name: str, raw_secret: str, owner_hash: str) -> int:
                    pvc_dir = work_root / f"work-{owner_hash}"
                    pvc_dir.mkdir(parents=True, exist_ok=True)
                    ag = SessionAgentServer(
                        host="127.0.0.1",
                        port=0,
                        secret=raw_secret,
                        work_dir=pvc_dir,
                        backend_mode="local-pty",
                        codex_mode="pod",
                        gateway_url=gw_upstream_url,
                        gateway_loopback_port=0,
                        allowed_git_host=ALLOWED_GIT_HOST,
                        route_tier=expected_route_tier,
                    )
                    await ag.start()
                    live_agents[pod_name] = ag
                    return ag.bound_port

                async def _spawn_gateway_sidecar(pod_name: str, gw_secret: str) -> tuple[int, int]:
                    holder = CachedDelegatedActorHolder()
                    fwd = SpiffeGatewayForwarder(
                        gateway_url=gw_upstream_url,
                        svid_cert_path=pki["svid_cert"],
                        svid_key_path=pki["svid_key"],
                        trust_bundle_path=pki["ca_cert"],
                        delegated_actor_fn=holder.get_assertion,
                        bind_host="127.0.0.1",
                        bind_port=0,
                        server_hostname="gateway.example.invalid",
                        route_tier=expected_route_tier,
                    )
                    ctrl = GatewayControlServer(
                        forwarder=fwd,
                        actor_holder=holder,
                        control_secret=gw_secret,
                        codex_mode="pod",
                        bind_host="127.0.0.1",
                        bind_port=0,
                    )
                    await fwd.start()
                    try:
                        await ctrl.start()
                    except Exception:
                        await fwd.shutdown()
                        raise
                    live_gw_fwds[pod_name] = fwd
                    live_gw_ctrls[pod_name] = ctrl
                    ag = live_agents.get(pod_name)
                    if ag is not None:
                        ag.gateway_loopback_port = fwd.bound_port
                    return fwd.bound_port, ctrl.bound_port

                async def _stop_pod_runtime(pod_name: str) -> None:
                    ctrl = live_gw_ctrls.pop(pod_name, None)
                    fwd = live_gw_fwds.pop(pod_name, None)
                    ag = live_agents.pop(pod_name, None)
                    for svc in (ctrl, fwd, ag):
                        if svc is not None:
                            try:
                                await svc.shutdown()
                            except Exception:  # noqa: BLE001
                                pass

                class _MockK8sFullTransport:
                    def request(
                        self,
                        method: str,
                        path: str,
                        body: dict[str, Any] | None = None,
                        *,
                        content_type: str = "application/json",
                    ) -> tuple[int, dict[str, Any]]:
                        del content_type
                        nonlocal uid_counter, pending_to_running_transitions
                        clean_path = path.split("?", 1)[0]

                        # PersistentVolumeClaim lifecycle for `UserWorkPvcManager`
                        if clean_path.endswith("/persistentvolumeclaims"):
                            if method == "GET":
                                with store_lock:
                                    return 200, {"items": [copy.deepcopy(v) for v in pvcs_store.values()]}
                            if method == "POST" and body is not None:
                                pvc_name = str(body["metadata"]["name"])
                                with store_lock:
                                    if pvc_name in pvcs_store:
                                        return 409, {"message": "already exists"}
                                    stored = copy.deepcopy(body)
                                    stored["metadata"]["uid"] = f"pvc-uid-{secrets.token_hex(6)}"
                                    stored["status"] = {"phase": "Bound"}
                                    pvcs_store[pvc_name] = stored
                                    return 201, copy.deepcopy(stored)
                        if "/persistentvolumeclaims/" in clean_path:
                            pvc_name = clean_path.rsplit("/persistentvolumeclaims/", 1)[1]
                            with store_lock:
                                if method == "GET":
                                    item = pvcs_store.get(pvc_name)
                                    return (200, copy.deepcopy(item)) if item else (404, {"message": "not found"})
                                if method == "DELETE":
                                    removed = pvcs_store.pop(pvc_name, None)
                                    return (200, {"status": "Success"}) if removed else (404, {"message": "not found"})

                        # Pod & Secret lifecycle (`Pending` -> `Running`/`Ready` polling + `DELETE` -> `404`, R1-C1)
                        if method == "GET" and clean_path.endswith("/pods"):
                            with store_lock:
                                items = list(pods_store.values())
                                if "warm-pool%3Dready" in path or "warm-pool=ready" in path:
                                    items = [
                                        p
                                        for p in items
                                        if p["metadata"]["labels"].get(f"{label_prefix}/warm-pool") == "ready"
                                    ]
                                return 200, {"items": [copy.deepcopy(p) for p in items]}
                        if method == "POST" and clean_path.endswith("/pods") and body is not None:
                            with store_lock:
                                uid_counter += 1
                                pname = body["metadata"]["name"]
                                created = copy.deepcopy(body)
                                created["metadata"]["uid"] = f"uid-desk-{uid_counter}"
                                created["metadata"]["resourceVersion"] = "1"
                                created["metadata"].setdefault("annotations", {})
                                # Real K8s API starts newly created pods in Pending (empty podIP, Ready=False).
                                created["status"] = {
                                    "phase": "Pending",
                                    "podIP": "",
                                    "conditions": [{"type": "Ready", "status": "False"}],
                                }
                                pods_store[pname] = created
                                pod_get_polls[pname] = 0
                            return 201, copy.deepcopy(created)
                        if method == "POST" and clean_path.endswith("/secrets") and body is not None:
                            sname = body["metadata"]["name"]
                            owner_pod = body["metadata"]["ownerReferences"][0]["name"]
                            raw_sec = base64.b64decode(body["data"]["secret"]).decode("utf-8")
                            if sname.endswith("-gw-secret"):
                                fut = asyncio.run_coroutine_threadsafe(
                                    _spawn_gateway_sidecar(owner_pod, raw_sec), loop
                                )
                                _loopback_port, ctrl_port = fut.result(timeout=10.0)
                                with store_lock:
                                    secrets_store[sname] = copy.deepcopy(body)
                                    pods_store[owner_pod]["metadata"].setdefault("annotations", {})[
                                        f"{label_prefix}/gateway-control-port"
                                    ] = str(ctrl_port)
                                return 201, copy.deepcopy(body)
                            with store_lock:
                                pod_lbls = pods_store[owner_pod]["metadata"].get("labels") or {}
                                owner_hash = str(pod_lbls.get(f"{label_prefix}/owner-sub-hash") or "warm")
                            fut = asyncio.run_coroutine_threadsafe(_spawn_agent(owner_pod, raw_sec, owner_hash), loop)
                            ag_port = fut.result(timeout=10.0)
                            with store_lock:
                                secrets_store[sname] = copy.deepcopy(body)
                                pods_store[owner_pod]["metadata"].setdefault("annotations", {})[
                                    f"{label_prefix}/agent-port"
                                ] = str(ag_port)
                            return 201, copy.deepcopy(body)
                        if method == "GET" and "/pods/" in clean_path:
                            pname = clean_path.rsplit("/pods/", 1)[1]
                            with store_lock:
                                cur = pods_store.get(pname)
                                if cur is None:
                                    return 404, {"message": "not found"}
                                pod_get_polls[pname] = pod_get_polls.get(pname, 0) + 1
                                anns = cur["metadata"].get("annotations") or {}
                                # First readiness poll observes Pending; second poll transitions to Running/Ready
                                # once both session-agent and gateway-bridge sidecar ports are ready!
                                if (
                                    cur["status"].get("phase") == "Pending"
                                    and pod_get_polls[pname] >= 2
                                    and f"{label_prefix}/agent-port" in anns
                                    and f"{label_prefix}/gateway-control-port" in anns
                                ):
                                    cur["status"] = {
                                        "phase": "Running",
                                        "podIP": "127.0.0.1",
                                        "conditions": [{"type": "Ready", "status": "True"}],
                                    }
                                    pending_to_running_transitions += 1
                                return 200, copy.deepcopy(cur)
                        if method == "DELETE" and "/pods/" in clean_path:
                            pname = clean_path.rsplit("/pods/", 1)[1]
                            with store_lock:
                                pods_store.pop(pname, None)
                                pod_get_polls.pop(pname, None)
                            fut = asyncio.run_coroutine_threadsafe(_stop_pod_runtime(pname), loop)
                            fut.result(timeout=10.0)
                            return 200, {"status": "Success"}
                        if method == "DELETE" and "/secrets/" in clean_path:
                            sname = clean_path.rsplit("/secrets/", 1)[1]
                            with store_lock:
                                secrets_store.pop(sname, None)
                            return 200, {"status": "Success"}
                        return 404, {"message": f"unexpected {method} {path}"}

                pod_cfg = SessionPodConfig(
                    image=BUILT_DESKTOP_IMAGE,
                    agent_port=7682,
                    runtime_class_name="kata",
                    task_label="terminal",
                    work_dir="/work",
                    codex_mode="pod",
                    gateway_url=gw_upstream_url,
                    spiffe_helper_image=SPIFFE_HELPER_IMAGE,
                    spiffe_trust_domain=TRUST_DOMAIN,
                    route_tier=expected_route_tier,
                    work_volume_mode="persistent-per-user",
                    work_volume_size="10Gi",
                    work_volume_storage_class="gp3-delete",
                    allowed_git_host=ALLOWED_GIT_HOST,
                )
                backend = KubernetesWarmPoolBackend(
                    namespace="workbench",
                    pod_config=pod_cfg,
                    label_prefix=label_prefix,
                    warm_pool_size=0,
                    persistent_pod_poll_interval_seconds=0.02,
                    transport=_MockK8sFullTransport(),
                )
                auth = Authenticator(
                    dev_login=False,
                    allowed_roles=("developer", "gitops"),
                    group_scheme="/{factory}/{stream}/{role}",
                    factory_name="sample-factory",
                    stream_name=STREAM_NAME,
                )
                broker = TerminalBroker(
                    host="127.0.0.1",
                    port=0,
                    backend=backend,
                    authenticator=auth,
                    max_sessions_per_user=1,
                    max_total_sessions=16,
                    base_path="/terminal",
                    label_prefix=label_prefix,
                    stream_name=STREAM_NAME,
                    desktop_enabled=True,
                    desktop_path="/desktop/",
                    desktop_storage_mode="ephemeral",
                    desktop_routing_judge="table-only",
                    desktop_codex_mode="pod",
                    desktop_data_class="confidential" if expected_route_tier == "self-hosted" else "normal",
                    desktop_hosted_model_clearance="normal",
                    desktop_work_volume_mode="persistent-per-user",
                    spiffe_trust_domain=TRUST_DOMAIN,
                    allowed_git_host=ALLOWED_GIT_HOST,
                    delegated_actor_key=actor_key,
                    enable_pod_control_push=not plant_disable_pod_control_push,
                )
                if plant_allow_external_wisp_target:
                    # Plant fault directly into this broker's WispMuxManager copy (never mutate module global!).
                    broker._wisp_manager._allowed = {**broker._wisp_manager._allowed, ("example.com", 443): "exec"}
                if plant_cross_user_handover_bypass:
                    # Plant fault directly into REAL WispMuxManager ownership check (`reserve_handover`, #184).
                    async def _broken_reserve(
                        *,
                        prev_conn_id: str,
                        session_id: str,
                        owner_sub_hash: str,
                        new_epoch: int,
                    ) -> tuple[Any, str]:
                        del session_id, owner_sub_hash, new_epoch
                        mux = broker._wisp_manager._by_conn_id.get(prev_conn_id)
                        if mux is None or mux.closed:
                            return None, "not_found"
                        return mux, "ok"

                    broker._wisp_manager.reserve_handover = _broken_reserve  # type: ignore[method-assign]
                await broker.start()

                idp = _MockKeycloakSsoIdp(users)
                await idp.start()

                stream_proxy = _MockStreamAppsLoginProxy(
                    idp=idp,
                    upstream_host="127.0.0.1",
                    upstream_port=broker.bound_port,
                    users=users,
                    plant_strip_coep=plant_strip_coep,
                )
                await stream_proxy.start()

                connect_portal = _MockConnectPortalServer(
                    idp=idp,
                    users=users,
                    stream_origin_fn=lambda: stream_proxy.origin,
                    plant_leak_unauthorized_stream=plant_leak_unauthorized_stream,
                    plant_leak_password=plant_leak_password,
                )
                await connect_portal.start()

                try:
                    # Full real-cluster path (#184 + #185 converged): ZERO standalone forwarder/credential servers,
                    # ZERO exec_9p monkey-patches; broker pushes GIT_AUTHOR_*, Git push grants, and delegated-actor
                    # assertions directly to per-pod SessionAgentServer and GatewayControlServer/SpiffeGatewayForwarder!
                    cfg = TerminalProbeConfig(
                        connect_url=f"{connect_portal.origin}/",
                        terminal_url=f"{stream_proxy.origin}/terminal/",
                        desktop_enabled=True,
                        desktop_url=f"{stream_proxy.origin}/desktop/",
                        stream_name=STREAM_NAME,
                        unauthorized_stream_name=UNAUTH_STREAM_NAME,
                        expected_storage_mode="ephemeral",
                        expected_work_volume_mode="persistent-per-user",
                        expected_codex_mode="pod",
                        expected_routing_judge="table-only",
                        expected_systemone_state=expected_systemone_state,
                        expected_route_tier=expected_route_tier,
                        responses_model="sample-responses-model",
                        expected_git_host=ALLOWED_GIT_HOST,
                        expected_git_repo=EXPECTED_GIT_REPO,
                        spiffe_trust_domain=TRUST_DOMAIN,
                        gateway_loopback_url="",
                        delegated_actor_hmac_env="PROBE_ACTOR_HMAC_HEX",
                        git_credential_endpoint="",
                        wipe_test_pvcs_on_cleanup=True,
                        allow_skip_in_pod_checks=allow_skip_in_pod_checks,
                        user_a=UserCredentialSpec(
                            username="alice",
                            email=users["alice"]["email"],
                            password_env="PROBE_PW_A",
                        ),
                        user_b=UserCredentialSpec(
                            username="bob",
                            email=users["bob"]["email"],
                            password_env="PROBE_PW_B",
                        ),
                        terminal_namespace="workbench",
                        allow_http_only=False,
                        label_prefix=label_prefix,
                        expected_runtime_class="kata",
                        expected_warm_pool_size=0,
                        timeout_seconds=12.0,
                        pool_replenish_timeout_seconds=10.0,
                    )
                    probe_env = {
                        "PROBE_PW_A": users["alice"]["password"],
                        "PROBE_PW_B": users["bob"]["password"],
                        "PROBE_ACTOR_HMAC_HEX": actor_key.hex(),
                        "PROBE_GIT_HELPER_PATH": str(WORKBENCH_DIR / "desktop" / "git-credential-nexus"),
                        "PROBE_WORKBENCH_DIR": str(probe_workbench_dir_override or WORKBENCH_DIR),
                    }

                    def _safe_list_pvcs(_c: Any) -> list[dict[str, Any]]:
                        with store_lock:
                            return [copy.deepcopy(v) for v in pvcs_store.values()]

                    with mock.patch.object(desktop_probe_mod, "_kubectl_list_work_pvcs", side_effect=_safe_list_pvcs):
                        report = await asyncio.to_thread(run_desktop_probe, cfg, env=probe_env)

                    with store_lock:
                        remaining_pods = list(pods_store.keys())
                        remaining_pvcs = list(pvcs_store.keys())
                    return {
                        "report": report,
                        "remaining_pods": remaining_pods,
                        "remaining_pvcs": remaining_pvcs,
                        "pending_to_running_transitions": pending_to_running_transitions,
                        "idp_login_forms": idp.login_form_serves,
                        "idp_silent_sso_grants": idp.silent_sso_grants,
                        "gateway_calls": list(mock_gw.received_calls),
                    }
                finally:
                    await connect_portal.shutdown()
                    await stream_proxy.shutdown()
                    await idp.shutdown()
                    await broker.shutdown()
                    await mock_gw.shutdown()
                    for pname in list(set(live_agents) | set(live_gw_ctrls) | set(live_gw_fwds)):
                        await _stop_pod_runtime(pname)

            return asyncio.run(_harness())
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)

    def test_full_six_check_desktop_e2e_probe_passes_against_real_stack(self) -> None:
        outcome = self._run_desktop_probe_against_stack()
        report = outcome["report"]
        rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        self.assertTrue(report.passed, f"desktop acceptance probe failed:\n{rendered}")
        self.assertEqual(len(report.checks), 6)
        self.assertEqual(report.cleanup_errors, [])
        self.assertEqual(
            [c.name for c in report.checks],
            [
                "desktop_upfront_connect_portal",
                "desktop_headers_csp_same_origin",
                "desktop_capability_fallback",
                "desktop_wisp_exec_9p_and_handover",
                "desktop_multi_user_isolation",
                "desktop_downstream_identity_and_gateway",
            ],
        )

        by_name = {c.name: c.details for c in report.checks}

        # Check 1: Upfront Connect Portal + Open Desktop & Open Terminal + zero JS/secrets/unauthorized Stream
        c1 = by_name["desktop_upfront_connect_portal"]
        self.assertTrue(c1["connectPortalChecked"])
        self.assertEqual(c1["unauthConnectStatus"], 302)
        self.assertEqual(c1["unauthorizedKubeconfigStatus"], 404)
        self.assertTrue(c1["zeroJs"])
        self.assertTrue(c1["zeroSecrets"])
        self.assertIn("/desktop/", c1["openDesktopHref"])
        self.assertIn("/terminal/", c1["openTerminalHref"])

        # Check 2: TRUE Silent SSO (2 users logged in once on connect -> 2 silent SSO grants on desktop!)
        c2 = by_name["desktop_headers_csp_same_origin"]
        self.assertTrue(c2["silentSsoVerified"])
        self.assertGreaterEqual(outcome["idp_silent_sso_grants"], 2)
        self.assertEqual(outcome["idp_login_forms"], 2)
        self.assertTrue(c2["ramOnlyVerified"])
        self.assertTrue(c2["zeroExternalAssetUrls"])
        self.assertEqual(c2["traversalStatus"], 404)

        # Check 3: Capability check + `/terminal/` fallback
        c3 = by_name["desktop_capability_fallback"]
        self.assertTrue(c3["fallbackBannerPresent"])
        self.assertEqual(c3["terminalFallbackHref"], "/terminal/")
        self.assertTrue(c3["desktopJsVerified"])

        # Check 4: Wisp allowlist + exec + 9p2000.L + fenced JSON & binary 0x05 HANDOVER + stale replay 404
        c4 = by_name["desktop_wisp_exec_9p_and_handover"]
        self.assertEqual(c4["blockedTargetsVerified"], 6)
        self.assertEqual(c4["ninePUidGid"], "65532:65532")
        self.assertTrue(c4["ninePChownBlocked"])
        self.assertTrue(c4["ninePTraversalBlocked"])
        self.assertEqual(c4["handoverMigratedStreams"], [10, 20])
        self.assertIs(c4["serverFenceSeen"], True)
        self.assertTrue(c4["binaryHandoverVerified"])
        self.assertEqual(c4["staleHandoverReplayStatus"], 404)
        self.assertTrue(c4["execAnd9pSurvivedOldWsClose"])
        self.assertNotEqual(c4["nonRootExecUid"], 0)

        # Check 5: Multi-user uniform 404 across sessions, handover hijacks, & PVC wipe + Reset VM preserves PVC
        c5 = by_name["desktop_multi_user_isolation"]
        self.assertEqual(c5["crossUserWispDirectStatus"], 404)
        self.assertEqual(c5["crossUserWispHandoverStatuses"], [404, 404])
        self.assertEqual(c5["pvcIsolation"]["crossUserWipeStatus"], 404)
        self.assertEqual(c5["pvcIsolation"]["unconfirmedOwnerWipeStatus"], 400)
        self.assertTrue(c5["pvcIsolation"]["resetVmSwappedPod"])
        self.assertTrue(c5["pvcIsolation"]["k8sPvcVerified"])
        # R1-C1: Prove real Pending -> Running readiness polling occurred for Alice, Bob, and Alice Reset VM!
        self.assertGreaterEqual(outcome["pending_to_running_transitions"], 3)

        # Check 6: Full real in-pod downstream identity + zero-key Responses + SystemOne fail-safe (zero shims!)
        c6 = by_name["desktop_downstream_identity_and_gateway"]
        self.assertEqual(c6["gitOverrideSpoofStatus"], 400)
        self.assertTrue(c6["gitIdentityInPodVerified"])
        self.assertEqual(c6["gitPushGrant"]["helperMode"], "in-pod-exec")
        self.assertTrue(c6["gitPushGrant"]["helperCliVerified"])
        self.assertTrue(c6["gitPushGrant"]["zeroFilesWritten"])
        self.assertTrue(c6["gitPushGrant"]["zeroFilesWrittenInHome"])
        self.assertTrue(c6["gitPushGrant"]["zeroFilesWrittenInWork"])
        self.assertEqual(c6["gitPushGrant"]["unconfirmedStatus"], 403)
        self.assertEqual(c6["gitPushGrant"]["humanTrueJwtStatus"], 403)
        self.assertTrue(c6["delegatedActor"]["signatureVerified"])
        self.assertIs(c6["delegatedActor"]["human"], False)
        self.assertTrue(c6["delegatedActor"]["zeroPii"])
        self.assertEqual(c6["delegatedActor"]["actSub"], STREAM_SPIFFE_ID)
        self.assertTrue(c6["gatewayResponses"]["checked"])
        self.assertEqual(c6["gatewayResponses"]["mode"], "in-pod-exec")
        self.assertEqual(c6["gatewayResponses"]["routeTier"], "hosted")
        self.assertTrue(c6["gatewayResponses"]["headerStripEchoVerified"])
        self.assertTrue(c6["gatewayResponses"]["spiffeEchoVerified"])
        self.assertTrue(c6["gatewayResponses"]["delegatedActorEchoVerified"])
        self.assertEqual(c6["gatewayResponses"]["gatewayTokenStatus"], 403)
        self.assertEqual(c6["gatewayResponses"]["responsesStatus"], 200)
        self.assertEqual(c6["gatewayResponses"]["inputTokens"], 18)
        self.assertEqual(c6["gatewayResponses"]["outputTokens"], 12)
        self.assertEqual(c6["gatewayResponses"]["systemoneFallbackDestination"], "pod")
        self.assertIs(c6["gatewayResponses"]["systemoneFallbackCacheable"], False)

        # R1-M3: Assert directly on REAL calls observed by the TLS 1.3 SPIFFE mTLS mock `core.gateway`!
        gw_calls = outcome["gateway_calls"]
        resp_calls = [c for c in gw_calls if c["path"] == "/v1/hosted/responses"]
        s1_calls = [c for c in gw_calls if c["path"] == "/v1/hosted/systemone"]
        self.assertEqual(len(resp_calls), 1, f"expected 1 /v1/hosted/responses call, got {gw_calls}")
        self.assertEqual(len(s1_calls), 1, f"expected 1 /v1/hosted/systemone call, got {gw_calls}")
        self.assertEqual(resp_calls[0]["spiffe"], STREAM_SPIFFE_ID)
        self.assertIs(resp_calls[0]["had_authorization"], False)
        self.assertIs(resp_calls[0]["had_api_key"], False)
        self.assertEqual(len(resp_calls[0]["delegated_actor"].split(".")), 3)

        # Verify zero leaked pods, zero leaked PVCs, and zero secrets in the JSON report!
        self.assertEqual(outcome["remaining_pods"], [])
        self.assertEqual(outcome["remaining_pvcs"], [])
        for forbidden_needle in (
            "synthetic-alice-desktop-pw",
            "synthetic-bob-desktop-pw",
            "__Host-ws_connect",
            "__Host-ws_app",
            "KEYCLOAK_IDENTITY",
            "probe-git-grant-",
        ):
            self.assertNotIn(forbidden_needle, rendered)

    def test_planted_unauthorized_stream_leak_on_connect_portal_fails_check_1(self) -> None:
        outcome = self._run_desktop_probe_against_stack(plant_leak_unauthorized_stream=True)
        report = outcome["report"]
        self.assertFalse(report.passed)
        c1 = next(c for c in report.checks if c.name == "desktop_upfront_connect_portal")
        self.assertFalse(c1.passed)
        self.assertIn(UNAUTH_STREAM_NAME, c1.error or "")

    def test_planted_connect_portal_password_leak_fails_check_1_without_echoing_password(self) -> None:
        # R1-H1: Catching a password leak MUST NOT write the plaintext password into probe JSON / --evidence!
        outcome = self._run_desktop_probe_against_stack(plant_leak_password=True)
        report = outcome["report"]
        rendered = json.dumps(report.to_dict(), sort_keys=True)
        self.assertFalse(report.passed)
        c1 = next(c for c in report.checks if c.name == "desktop_upfront_connect_portal")
        self.assertFalse(c1.passed)
        self.assertIn("userA password", c1.error or "")
        self.assertNotIn("synthetic-alice-desktop-pw", rendered)

    def test_planted_missing_coep_header_fails_check_2(self) -> None:
        outcome = self._run_desktop_probe_against_stack(plant_strip_coep=True)
        report = outcome["report"]
        self.assertFalse(report.passed)
        c2 = next(c for c in report.checks if c.name == "desktop_headers_csp_same_origin")
        self.assertFalse(c2.passed)
        self.assertIn("COEP", c2.error or "")

    def test_planted_real_wisp_allowlist_bypass_fails_check_4(self) -> None:
        # R1-M3: Plant fault directly into the REAL broker WispMuxManager allowlist.
        outcome = self._run_desktop_probe_against_stack(plant_allow_external_wisp_target=True)
        report = outcome["report"]
        self.assertFalse(report.passed)
        c4 = next(c for c in report.checks if c.name == "desktop_wisp_exec_9p_and_handover")
        self.assertFalse(c4.passed)
        self.assertIn("example.com:443", c4.error or "")

    def test_planted_real_cross_user_handover_bypass_fails_check_5(self) -> None:
        # R1-M3: Plant fault directly into the REAL broker WispMuxManager cross-user handover lookup.
        outcome = self._run_desktop_probe_against_stack(plant_cross_user_handover_bypass=True)
        report = outcome["report"]
        self.assertFalse(report.passed)
        c5 = next(c for c in report.checks if c.name == "desktop_multi_user_isolation")
        self.assertFalse(c5.passed)
        self.assertIn("HANDOVER", c5.error or "")

    def test_check_6_fails_closed_when_in_pod_git_identity_missing_and_skip_disabled(self) -> None:
        # R1-H2: Probe MUST fail closed (never silently pass) when broker fails to push GIT_* env into pod!
        outcome = self._run_desktop_probe_against_stack(
            plant_disable_pod_control_push=True,
            allow_skip_in_pod_checks=False,
        )
        report = outcome["report"]
        self.assertFalse(report.passed)
        c6 = next(c for c in report.checks if c.name == "desktop_downstream_identity_and_gateway")
        self.assertFalse(c6.passed)
        self.assertIn("in-pod Git identity", c6.error or "")

    def test_planted_unstripped_gateway_auth_header_fails_check_6(self) -> None:
        outcome = self._run_desktop_probe_against_stack(plant_report_auth_leaked=True)
        report = outcome["report"]
        self.assertFalse(report.passed)
        c6 = next(c for c in report.checks if c.name == "desktop_downstream_identity_and_gateway")
        self.assertFalse(c6.passed)
        self.assertIn("strip client auth headers", c6.error or "")

    def test_in_pod_exec_check_6_exercises_git_env_helper_and_gateway_with_systemone_available(self) -> None:
        # R2-H1 + R2-H2: Exercise BOTH `in_pod_git_py` AND `in_pod_gw_py` INSIDE the live SessionAgentServer
        # over Wisp `nexus-exec` with `allow_skip_in_pod_checks=False` and live SystemOne (`tab` verdict)!
        outcome = self._run_desktop_probe_against_stack(
            expected_route_tier="hosted",
            expected_systemone_state="available",
            plant_systemone_available=True,
            allow_skip_in_pod_checks=False,
        )
        report = outcome["report"]
        rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        self.assertTrue(report.passed, f"in-pod exec Check 6 failed:\n{rendered}")
        c6 = next(c for c in report.checks if c.name == "desktop_downstream_identity_and_gateway").details
        self.assertTrue(c6["gitIdentityInPodVerified"])
        self.assertEqual(c6["gitPushGrant"]["helperMode"], "in-pod-exec")
        self.assertTrue(c6["gitPushGrant"]["helperCliVerified"])
        self.assertTrue(c6["gitPushGrant"]["zeroFilesWrittenInHome"])
        self.assertTrue(c6["gitPushGrant"]["zeroFilesWrittenInWork"])
        self.assertEqual(c6["gatewayResponses"]["mode"], "in-pod-exec")
        self.assertEqual(c6["gatewayResponses"]["routeTier"], "hosted")
        self.assertEqual(c6["gatewayResponses"]["systemoneState"], "available")
        self.assertEqual(c6["gatewayResponses"]["systemoneFallbackDestination"], "tab")
        self.assertIs(c6["gatewayResponses"]["systemoneFallbackCacheable"], True)

        gw_paths = [c["path"] for c in outcome["gateway_calls"]]
        self.assertIn("/v1/hosted/responses", gw_paths)
        self.assertIn("/v1/hosted/systemone", gw_paths)

    def test_in_pod_exec_check_6_supports_self_hosted_w10_route_tier(self) -> None:
        # R2-H2: Verify elevated/confidential Streams (`expectedRouteTier: self-hosted`) call `/v1/self-hosted/responses`!
        outcome = self._run_desktop_probe_against_stack(
            expected_route_tier="self-hosted",
            expected_systemone_state="absent",
            allow_skip_in_pod_checks=False,
        )
        report = outcome["report"]
        rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        self.assertTrue(report.passed, f"self-hosted tier Check 6 failed:\n{rendered}")
        c6 = next(c for c in report.checks if c.name == "desktop_downstream_identity_and_gateway").details
        self.assertEqual(c6["gatewayResponses"]["routeTier"], "self-hosted")
        self.assertEqual(c6["gatewayResponses"]["systemoneFallbackDestination"], "pod")
        self.assertIs(c6["gatewayResponses"]["systemoneFallbackCacheable"], False)
        gw_paths = [c["path"] for c in outcome["gateway_calls"]]
        self.assertIn("/v1/self-hosted/responses", gw_paths)
        self.assertIn("/v1/self-hosted/systemone", gw_paths)

    def test_ed25519_public_key_verifier_and_portal_hardening(self) -> None:
        # R2-M4 + L1 + L2 + L4: EdDSA public-key verification, non-Ed25519 key refusal, OpenSSL 3 diagnostic,
        # URL query stripping, and anchored `href=` / wrong-origin rejection!
        from desktop.delegated_actor import DelegatedActorError, DelegatedActorSigner, DelegatedActorVerifier
        from harness.probes.terminal.probe import _strip_url_query

        # L1: Query strings containing OAuth codes/states are stripped cleanly.
        self.assertEqual(
            _strip_url_query("https://id.example.invalid/realms/f/auth?code=secret-code&state=s1"),
            "https://id.example.invalid/realms/f/auth",
        )

        # L2: `data-href=` cannot spoof `href=`, and wrong-origin Open Desktop link is rejected even if path differs.
        base_hdrs = {
            "content-security-policy": ["default-src 'none'; frame-ancestors 'none'"],
            "x-frame-options": ["DENY"],
            "x-content-type-options": ["nosniff"],
            "cache-control": ["no-store"],
        }
        spoof_data_href = (
            b'<article data-stream="desktop-sample">'
            b'<a data-href="https://desktop-sample.apps.example.invalid/desktop/" href="https://evil.invalid/steal">Open Desktop</a>'
            b'<a href="https://desktop-sample.apps.example.invalid/terminal/">Open Terminal</a></article>'
        )
        with self.assertRaises(AssertionError) as ctx_origin:
            desktop_probe_mod._audit_connect_portal_response(
                status=200,
                headers=base_hdrs,
                body=spoof_data_href,
                stream_name="desktop-sample",
                expected_stream_origin="https://desktop-sample.apps.example.invalid",
                desktop_path="/desktop/",
                terminal_path="/terminal/",
            )
        self.assertIn("evil.invalid", str(ctx_origin.exception))

        # L2: Unquoted href=... attributes MUST also be parsed and rejected on origin mismatch.
        unquoted_href = (
            b'<article data-stream="desktop-sample">'
            b'<a href=https://evil.invalid/steal>Open Desktop</a>'
            b'<a href="https://desktop-sample.apps.example.invalid/terminal/">Open Terminal</a></article>'
        )
        with self.assertRaises(AssertionError) as ctx_unq:
            desktop_probe_mod._audit_connect_portal_response(
                status=200,
                headers=base_hdrs,
                body=unquoted_href,
                stream_name="desktop-sample",
                expected_stream_origin="https://desktop-sample.apps.example.invalid",
                desktop_path="/desktop/",
                terminal_path="/terminal/",
            )
        self.assertIn("evil.invalid", str(ctx_unq.exception))

        # R4-M1 + L1: Slash/quote-adjacent HTML attributes and uppercase/tab/backslash URL variants MUST be caught.
        allowed = "https://desktop-sample.apps.example.invalid"
        for bad_html in (
            '<img/src="https://evil.invalid/x">',
            '<img alt="x"src="https://evil.invalid/x">',
            '<img src=HTTPS://EVIL.INVALID/x>',
            '<img src="/\\evil.invalid/x">',
            '<img src="ht\ttp://evil.invalid/x">',
            '<img src="http:evil.invalid/x">',
        ):
            ext = desktop_probe_mod._find_external_urls_in_html(bad_html, allowed)
            self.assertTrue(ext, f"expected external URL detection for {bad_html!r}")
        self.assertEqual(
            desktop_probe_mod._find_external_urls_in_html(
                '<img data-src="https://ignored.invalid/ok" src="https://desktop-sample.apps.example.invalid:443/desktop/logo.svg">',
                allowed,
            ),
            [],
        )

        # R3-M2: Real ephemeral Ed25519 + RSA keypair verification (positive, tampered payload,
        # wrong Ed25519 key, real RSA PEM refusal) via real OpenSSL 3+ CLI and/or real `cryptography`,
        # alongside the OpenSSL 1.1 `-rawin` diagnostic check.
        def _find_openssl3() -> str | None:
            candidates = [
                shutil.which("openssl"),
                "/usr/bin/openssl",
                "/opt/homebrew/opt/openssl@3/bin/openssl",
                "/usr/local/opt/openssl@3/bin/openssl",
            ]
            seen: set[str] = set()
            for cand in candidates:
                if not cand or cand in seen or not Path(cand).is_file():
                    continue
                seen.add(cand)
                res = subprocess.run([cand, "version"], capture_output=True, text=True, check=False)
                if res.returncode == 0 and (res.stdout.startswith("OpenSSL 3.") or res.stdout.startswith("OpenSSL 4.")):
                    return cand
            return None

        def _tamper_jws_signature(tok: str) -> str:
            hdr_b64, pay_b64, sig_b64 = tok.split(".")
            pad = "=" * ((4 - (len(sig_b64) % 4)) % 4)
            sig_raw = bytearray(base64.urlsafe_b64decode(sig_b64 + pad))
            sig_raw[0] ^= 0xFF
            tampered_sig = base64.urlsafe_b64encode(bytes(sig_raw)).decode("ascii").rstrip("=")
            return f"{hdr_b64}.{pay_b64}.{tampered_sig}"

        ran_real_ed25519 = False
        openssl3 = _find_openssl3()

        with tempfile.TemporaryDirectory(prefix="ws-ux4e-ed25519-") as td:
            td_path = Path(td)
            real_pub1_pem: Path | None = None

            if openssl3:
                priv1 = td_path / "ed1_priv.pem"
                pub1 = td_path / "ed1_pub.pem"
                priv2 = td_path / "ed2_priv.pem"
                pub2 = td_path / "ed2_pub.pem"
                rsa_priv = td_path / "rsa_priv.pem"
                rsa_pub = td_path / "rsa_pub.pem"
                for p_priv, p_pub, algo_args in (
                    (priv1, pub1, ["-algorithm", "ED25519"]),
                    (priv2, pub2, ["-algorithm", "ED25519"]),
                    (rsa_priv, rsa_pub, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
                ):
                    subprocess.run([openssl3, "genpkey", *algo_args, "-out", str(p_priv)], check=True, capture_output=True)
                    subprocess.run([openssl3, "pkey", "-in", str(p_priv), "-pubout", "-out", str(p_pub)], check=True, capture_output=True)
                real_pub1_pem = pub1

                def _sign_openssl3(priv_path: Path):
                    def _sign(msg: bytes) -> bytes:
                        m_in = td_path / "sign_msg.bin"
                        s_out = td_path / "sign_out.bin"
                        m_in.write_bytes(msg)
                        subprocess.run(
                            [openssl3, "pkeyutl", "-sign", "-inkey", str(priv_path), "-rawin", "-in", str(m_in), "-out", str(s_out)],
                            check=True,
                            capture_output=True,
                        )
                        return s_out.read_bytes()
                    return _sign

                token_real = DelegatedActorSigner(
                    algorithm="EdDSA",
                    ed25519_private_key=_sign_openssl3(priv1),
                ).mint(
                    stream=STREAM_NAME,
                    sub_hash="0123456789ab",
                    session_id="tui-deadbeefcafe",
                    trust_domain=TRUST_DOMAIN,
                )

                with mock.patch.dict(sys.modules, {"cryptography": None}), mock.patch.object(
                    desktop_probe_mod.shutil, "which", return_value=openssl3
                ):
                    v1 = DelegatedActorVerifier(
                        algorithm="EdDSA",
                        ed25519_public_key=desktop_probe_mod._build_ed25519_verifier_from_pem(pub1),
                        expected_trust_domain=TRUST_DOMAIN,
                        expected_stream=STREAM_NAME,
                    )
                    claims = v1.verify(
                        token_real,
                        expected_stream=STREAM_NAME,
                        expected_sub_hash="0123456789ab",
                        expected_session_id="tui-deadbeefcafe",
                        expected_trust_domain=TRUST_DOMAIN,
                    )
                    self.assertIs(claims.human, False)

                    # Tampered signature MUST fail real OpenSSL 3+ verification.
                    with self.assertRaises(DelegatedActorError):
                        v1.verify(_tamper_jws_signature(token_real), expected_stream=STREAM_NAME, expected_trust_domain=TRUST_DOMAIN)

                    # Wrong Ed25519 public key MUST fail real OpenSSL 3+ verification.
                    v2 = DelegatedActorVerifier(
                        algorithm="EdDSA",
                        ed25519_public_key=desktop_probe_mod._build_ed25519_verifier_from_pem(pub2),
                        expected_trust_domain=TRUST_DOMAIN,
                        expected_stream=STREAM_NAME,
                    )
                    with self.assertRaises(DelegatedActorError):
                        v2.verify(token_real, expected_stream=STREAM_NAME, expected_trust_domain=TRUST_DOMAIN)

                    # Real RSA PEM MUST be refused fail-closed on OpenSSL fallback too.
                    with self.assertRaises(ValueError) as ctx_rsa_cli:
                        desktop_probe_mod._build_ed25519_verifier_from_pem(rsa_pub)
                    self.assertIn("Ed25519", str(ctx_rsa_cli.exception))

                    # Mocked OpenSSL 1.1 `-rawin` error MUST raise clear RuntimeError diagnostic.
                    with mock.patch.object(
                        desktop_probe_mod.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(
                            args=[], returncode=1, stdout="", stderr="pkeyutl: Option unknown option -rawin"
                        ),
                    ):
                        with self.assertRaises(RuntimeError) as ctx_ossl:
                            v1.verify(token_real, expected_stream=STREAM_NAME, expected_trust_domain=TRUST_DOMAIN)
                        self.assertIn("OpenSSL 3+", str(ctx_ossl.exception))

                ran_real_ed25519 = True

            # Exercise real `cryptography` Ed25519PrivateKey/Ed25519PublicKey + RSA refusal when installed.
            try:
                from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa  # type: ignore[import-not-found]
                from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]
                    Ed25519PrivateKey,
                )
                from cryptography.hazmat.primitives.serialization import (  # type: ignore[import-not-found]
                    Encoding,
                    PublicFormat,
                )
            except ImportError:
                # Still verify the `isinstance(..., Ed25519PublicKey)` guard when cryptography loads non-Ed25519 keys.
                class _FakeEd25519Pub:
                    pass

                class _FakeRsaPub:
                    pass

                fake_ed_mod = type(sys)("cryptography.hazmat.primitives.asymmetric.ed25519")
                fake_ed_mod.Ed25519PublicKey = _FakeEd25519Pub  # type: ignore[attr-defined]
                fake_ser_mod = type(sys)("cryptography.hazmat.primitives.serialization")
                fake_ser_mod.load_pem_public_key = lambda _b: _FakeRsaPub()  # type: ignore[attr-defined]
                fallback_pem = real_pub1_pem or (td_path / "dummy.pem")
                if not fallback_pem.exists():
                    fallback_pem.write_text("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n", encoding="utf-8")
                with mock.patch.dict(
                    sys.modules,
                    {
                        "cryptography": type(sys)("cryptography"),
                        "cryptography.hazmat": type(sys)("cryptography.hazmat"),
                        "cryptography.hazmat.primitives": type(sys)("cryptography.hazmat.primitives"),
                        "cryptography.hazmat.primitives.asymmetric": type(sys)("cryptography.hazmat.primitives.asymmetric"),
                        "cryptography.hazmat.primitives.asymmetric.ed25519": fake_ed_mod,
                        "cryptography.hazmat.primitives.serialization": fake_ser_mod,
                    },
                ):
                    with self.assertRaises(ValueError) as ctx_rsa:
                        desktop_probe_mod._build_ed25519_verifier_from_pem(fallback_pem)
                    self.assertIn("Ed25519", str(ctx_rsa.exception))
            else:
                k1 = Ed25519PrivateKey.generate()
                k2 = Ed25519PrivateKey.generate()
                rk = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
                c_pub1 = td_path / "crypto_ed1_pub.pem"
                c_pub2 = td_path / "crypto_ed2_pub.pem"
                c_rsa_pub = td_path / "crypto_rsa_pub.pem"
                c_pub1.write_bytes(k1.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
                c_pub2.write_bytes(k2.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
                c_rsa_pub.write_bytes(rk.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

                token_crypto = DelegatedActorSigner(algorithm="EdDSA", ed25519_private_key=k1).mint(
                    stream=STREAM_NAME,
                    sub_hash="0123456789ab",
                    session_id="tui-deadbeefcafe",
                    trust_domain=TRUST_DOMAIN,
                )
                vc1 = DelegatedActorVerifier(
                    algorithm="EdDSA",
                    ed25519_public_key=desktop_probe_mod._build_ed25519_verifier_from_pem(c_pub1),
                    expected_trust_domain=TRUST_DOMAIN,
                    expected_stream=STREAM_NAME,
                )
                claims_c = vc1.verify(
                    token_crypto,
                    expected_stream=STREAM_NAME,
                    expected_sub_hash="0123456789ab",
                    expected_session_id="tui-deadbeefcafe",
                    expected_trust_domain=TRUST_DOMAIN,
                )
                self.assertIs(claims_c.human, False)
                with self.assertRaises(DelegatedActorError):
                    vc1.verify(_tamper_jws_signature(token_crypto), expected_stream=STREAM_NAME, expected_trust_domain=TRUST_DOMAIN)
                vc2 = DelegatedActorVerifier(
                    algorithm="EdDSA",
                    ed25519_public_key=desktop_probe_mod._build_ed25519_verifier_from_pem(c_pub2),
                    expected_trust_domain=TRUST_DOMAIN,
                    expected_stream=STREAM_NAME,
                )
                with self.assertRaises(DelegatedActorError):
                    vc2.verify(token_crypto, expected_stream=STREAM_NAME, expected_trust_domain=TRUST_DOMAIN)
                with self.assertRaises(ValueError) as ctx_c_rsa:
                    desktop_probe_mod._build_ed25519_verifier_from_pem(c_rsa_pub)
                self.assertIn("Ed25519", str(ctx_c_rsa.exception))
                ran_real_ed25519 = True

            self.assertTrue(
                ran_real_ed25519,
                "neither OpenSSL 3+ CLI nor Python cryptography was available to run real Ed25519 verification",
            )

    def test_missing_gateway_bridge_fails_check_6_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ux4e-empty-wb-") as empty_wb:
            out = self._run_desktop_probe_against_stack(
                allow_skip_in_pod_checks=False,
                probe_workbench_dir_override=Path(empty_wb),
            )
        report = out["report"]
        self.assertFalse(report.passed)
        by_name = {c.name: c for c in report.checks}
        self.assertFalse(by_name["desktop_downstream_identity_and_gateway"].passed)
        self.assertIn("gateway_bridge.py not found", by_name["desktop_downstream_identity_and_gateway"].error)


if __name__ == "__main__":
    unittest.main()
