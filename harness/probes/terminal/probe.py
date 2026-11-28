#!/usr/bin/env python3
# Feature: WS-UX-3c, WS-UX-4e
"""Real-cluster multi-user acceptance probe for Nexus interactive terminal & hybrid desktop workbenches (SPEC.md §§5.8, 5.10).

Executes six fail-closed end-to-end verification checks against a real
`https://<stream>.<appDomain>/terminal/` endpoint behind `apps-login` (Keycloak OIDC) +
`terminal-broker` + per-user Kata `terminal-session` pods (and is unit-tested offline against
the real `broker.py`, `KubernetesWarmPoolBackend`, `session_agent.py`, and `nexus-attach` CLI):

  1. `auth_gate_and_header_spoof`: unauthenticated access redirects to OIDC (`302`), and
     `X-Forwarded-Uri` / `X-Original-URL` / `X-Forwarded-User` spoofing fails closed
     (`302` to the exact OIDC IdP across both terminal and sibling routes; `302`/`401`/`403`/`404` on `/ws/attach/`).
  2. `multi_user_isolation`: two distinct authenticated users (`userA` and `userB`) each spawn
     multiple simultaneous TUIs in the same Stream with strictly distinct Pods (`owner-sub-hash`),
     isolated per-pod `tmpfs` (`$TMPDIR`/`$HOME`), uniform `404` on cross-user list/GET/reset/
     attach-token/DELETE/WebSocket, and `400` refusal of client owner-override fields.
  3. `disconnect_reattach_persistence`: closing a browser WebSocket and reconnecting preserves
     the same Pod, shell state, scratch file, and a live background process PID.
  4. `throwaway_reset`: `POST /api/sessions/<id>/reset` destroys the tainted Pod, wipes dirty
     scratch state, claims a fresh warm-pool Pod cleanly (`warm_hit`), notifies attached clients
     with `session_reset`, and replenishes the standing warm pool.
  5. `native_attach_cli`: `tools/terminal-workbench/nexus-attach` authenticates via a single-use
     `/ws/attach/<session_id>` HMAC token (zero cookies), resizes the PTY, exchanges live
     bidirectional I/O with the exact same live session co-attached to the browser WebSocket, and
     refuses token replay (`401`) and mismatched `Origin` (`403`).
  6. `cswsh_origin_defense`: `POST /api/sessions` and browser `/ws/sessions/<id>` WebSocket
     upgrades reject missing and mismatched `Origin` headers with `403` (CSWSH/CSRF defense).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import html
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Mapping
from urllib.parse import urlencode, urljoin, urlsplit

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
NEXUS_ATTACH_PATH = WORKBENCH_DIR / "nexus-attach"

if str(WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(WORKBENCH_DIR))

from ws_protocol import (  # noqa: E402
    OP_BINARY,
    OP_TEXT,
    SyncWebSocketClient,
    WebSocketError,
)

PROBE_SCHEMA = "terminal-acceptance-probe/v1"
OWNER_HASH_RE = re.compile(r"^[0-9a-f]{12}$")
WS_STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")
FORM_TAG_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
ACTION_ATTR_RE = re.compile(r'\baction\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', re.IGNORECASE)
ID_KC_LOGIN_RE = re.compile(r'\bid\s*=\s*(?:"kc-form-login"|\'kc-form-login\')', re.IGNORECASE)
SAFE_NS_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

ALLOWED_TOP_KEYS = frozenset(
    {
        "schema",
        "connectUrl",
        "terminalUrl",
        "desktopUrl",
        "streamName",
        "unauthorizedStreamName",
        "expectedStorageMode",
        "expectedWorkVolumeMode",
        "expectedCodexMode",
        "expectedRoutingJudge",
        "expectedSystemOneState",
        "expectedRouteTier",
        "responsesModel",
        "expectedGitHost",
        "expectedGitRepo",
        "spiffeTrustDomain",
        "gatewayLoopbackUrl",
        "delegatedActorPublicKeyFile",
        "delegatedActorHmacEnv",
        "gitCredentialEndpoint",
        "gitCredentialTokenEnv",
        "wipeTestPvcsOnCleanup",
        "allowSkipConnectPortal",
        "allowSkipInPodChecks",
        "siblingPath",
        "caFile",
        "terminalNamespace",
        "allowHttpOnly",
        "kubeconfig",
        "labelPrefix",
        "expectedRuntimeClass",
        "expectedWarmPoolSize",
        "timeoutSeconds",
        "poolReplenishTimeoutSeconds",
        "userA",
        "userB",
    }
)
ALLOWED_USER_KEYS = frozenset({"username", "email", "passwordEnv", "cookieEnv"})
FORBIDDEN_LITERAL_SECRET_KEYS = frozenset(
    {"password", "cookie", "token", "secret", "hmacKey", "delegatedActorKey", "gitCredentialToken"}
)
ALLOWED_STORAGE_MODES = frozenset({"ephemeral", "browser-cache"})
ALLOWED_WORK_VOLUME_MODES = frozenset({"ephemeral", "persistent-per-user"})
ALLOWED_CODEX_MODES = frozenset({"pod", "tab"})
ALLOWED_ROUTING_JUDGES = frozenset({"table-only", "gateway-systemone"})
ALLOWED_SYSTEMONE_STATES = frozenset({"absent", "available"})
ALLOWED_ROUTE_TIERS = frozenset({"hosted", "self-hosted"})


@dataclass(frozen=True)
class UserCredentialSpec:
    """Credential locator for one probe user (always read from environment, never stored in YAML)."""

    username: str
    password_env: str = ""
    cookie_env: str = ""
    email: str = ""

    def resolve_password(self, env: Mapping[str, str] | None = None) -> str:
        src = os.environ if env is None else env
        return src.get(self.password_env, "") if self.password_env else ""

    def resolve_cookie(self, env: Mapping[str, str] | None = None) -> str:
        src = os.environ if env is None else env
        return src.get(self.cookie_env, "").strip() if self.cookie_env else ""


@dataclass(frozen=True)
class TerminalProbeConfig:
    """Validated target parameters for the multi-user terminal and opt-in hybrid desktop acceptance probe."""

    terminal_url: str
    user_a: UserCredentialSpec
    user_b: UserCredentialSpec
    sibling_path: str = ""
    ca_file: str | None = None
    terminal_namespace: str = ""
    allow_http_only: bool = False
    kubeconfig: str = ""
    label_prefix: str = "workspace.example.invalid"
    expected_runtime_class: str = ""
    expected_warm_pool_size: int = 1
    timeout_seconds: float = 15.0
    pool_replenish_timeout_seconds: float = 20.0
    desktop_enabled: bool = False
    desktop_url: str = ""
    connect_url: str = ""
    stream_name: str = ""
    unauthorized_stream_name: str = ""
    expected_storage_mode: str = "ephemeral"
    expected_work_volume_mode: str = "ephemeral"
    expected_codex_mode: str = "pod"
    expected_routing_judge: str = "table-only"
    expected_systemone_state: str = "absent"
    expected_route_tier: str = "hosted"
    responses_model: str = ""
    expected_git_host: str = ""
    expected_git_repo: str = ""
    spiffe_trust_domain: str = ""
    gateway_loopback_url: str = ""
    delegated_actor_public_key_file: str = ""
    delegated_actor_hmac_env: str = ""
    git_credential_endpoint: str = ""
    git_credential_token_env: str = ""
    wipe_test_pvcs_on_cleanup: bool = False
    allow_skip_connect_portal: bool = False
    allow_skip_in_pod_checks: bool = False


@dataclass
class ProbeCheckResult:
    """Outcome of one numbered acceptance check."""

    name: str
    passed: bool
    duration_ms: float
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class ProbeReport:
    """Structured acceptance report (contains zero passwords, cookies, or attach tokens)."""

    schema: str
    target_url: str
    passed: bool
    total_duration_ms: float
    checks: list[ProbeCheckResult]
    cleanup_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "targetUrl": self.target_url,
            "passed": self.passed,
            "totalDurationMs": round(self.total_duration_ms, 2),
            "checks": [asdict(c) for c in self.checks],
            "cleanupErrors": list(self.cleanup_errors),
        }


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _parse_terminal_url(raw_url: str) -> tuple[str, str, int, str, str, bool]:
    """Parses `terminal_url` into `(scheme, host, port, origin, base_path, use_tls)`."""
    parsed = urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"terminalUrl must use https:// (or loopback http://), got {raw_url!r}")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("terminalUrl must not contain userinfo, query parameters, or fragments")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"terminalUrl is missing hostname: {raw_url!r}")
    use_tls = scheme == "https"
    if not use_tls and not _is_loopback_host(host):
        raise ValueError(
            f"plaintext http:// terminalUrl is permitted only for loopback hosts; got {host!r}"
        )
    default_port = 443 if use_tls else 80
    port = parsed.port or default_port
    if not (1 <= port <= 65535):
        raise ValueError(f"terminalUrl port out of range: {port}")
    host_fmt = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{host_fmt}" if port == default_port else f"{scheme}://{host_fmt}:{port}"
    base_path = parsed.path.rstrip("/")
    if not base_path.startswith("/"):
        base_path = "/" + base_path if base_path else ""
    return scheme, host, port, origin, base_path, use_tls


def validate_probe_config(cfg: TerminalProbeConfig) -> list[str]:
    """Validates a `TerminalProbeConfig` fail-closed without making network calls."""
    errors: list[str] = []
    try:
        _parse_terminal_url(cfg.terminal_url)
    except ValueError as exc:
        errors.append(str(exc))

    if cfg.sibling_path and (not cfg.sibling_path.startswith("/") or ".." in cfg.sibling_path):
        errors.append(f"siblingPath must be a safe absolute path, got {cfg.sibling_path!r}")

    if cfg.ca_file and not Path(cfg.ca_file).is_file():
        errors.append(f"caFile does not exist: {cfg.ca_file}")

    if cfg.kubeconfig and not Path(cfg.kubeconfig).is_file():
        errors.append(f"kubeconfig does not exist: {cfg.kubeconfig}")

    if not cfg.terminal_namespace and not cfg.allow_http_only:
        errors.append(
            "terminalNamespace is required for pod-level isolation and Throwaway Reset verification "
            "(or explicitly set allowHttpOnly: true for HTTP/WSS-only checks)"
        )

    if cfg.terminal_namespace and not SAFE_NS_RE.fullmatch(cfg.terminal_namespace):
        errors.append(f"terminalNamespace is not a valid DNS label: {cfg.terminal_namespace!r}")

    if cfg.expected_runtime_class and not SAFE_NS_RE.fullmatch(cfg.expected_runtime_class):
        errors.append(
            f"expectedRuntimeClass is not a valid DNS label: {cfg.expected_runtime_class!r}"
        )

    if cfg.expected_warm_pool_size < 0 or cfg.expected_warm_pool_size > 8:
        errors.append(f"expectedWarmPoolSize must be in 0..8, got {cfg.expected_warm_pool_size}")

    if cfg.timeout_seconds <= 0 or cfg.timeout_seconds > 300:
        errors.append(f"timeoutSeconds must be in (0, 300], got {cfg.timeout_seconds}")

    if cfg.pool_replenish_timeout_seconds <= 0 or cfg.pool_replenish_timeout_seconds > 300:
        errors.append(
            f"poolReplenishTimeoutSeconds must be in (0, 300], got {cfg.pool_replenish_timeout_seconds}"
        )

    for label, user in (("userA", cfg.user_a), ("userB", cfg.user_b)):
        if not user.username.strip():
            errors.append(f"{label}.username is required")
        if not user.password_env.strip() and not user.cookie_env.strip():
            errors.append(f"{label} must specify passwordEnv or cookieEnv")

    if (
        cfg.user_a.username.strip()
        and cfg.user_b.username.strip()
        and cfg.user_a.username.strip() == cfg.user_b.username.strip()
    ):
        errors.append("userA.username and userB.username must be distinct users")

    if cfg.desktop_url:
        try:
            _ds, _dh, _dp, _do, dpath, _dtls = _parse_terminal_url(cfg.desktop_url)
            if not dpath or dpath == "/":
                errors.append(f"desktopUrl must use a non-root path prefix, got {cfg.desktop_url!r}")
        except ValueError as exc:
            errors.append(str(exc).replace("terminalUrl", "desktopUrl"))

    if cfg.connect_url:
        try:
            _parse_terminal_url(cfg.connect_url)
        except ValueError as exc:
            errors.append(str(exc).replace("terminalUrl", "connectUrl"))

    if cfg.stream_name and not SAFE_NS_RE.fullmatch(cfg.stream_name):
        errors.append(f"streamName is not a valid DNS label: {cfg.stream_name!r}")

    if cfg.unauthorized_stream_name and not SAFE_NS_RE.fullmatch(cfg.unauthorized_stream_name):
        errors.append(
            f"unauthorizedStreamName is not a valid DNS label: {cfg.unauthorized_stream_name!r}"
        )

    if cfg.expected_storage_mode not in ALLOWED_STORAGE_MODES:
        errors.append(f"expectedStorageMode must be in {sorted(ALLOWED_STORAGE_MODES)}, got {cfg.expected_storage_mode!r}")

    if cfg.expected_work_volume_mode not in ALLOWED_WORK_VOLUME_MODES:
        errors.append(
            f"expectedWorkVolumeMode must be in {sorted(ALLOWED_WORK_VOLUME_MODES)}, got {cfg.expected_work_volume_mode!r}"
        )

    if cfg.expected_codex_mode not in ALLOWED_CODEX_MODES:
        errors.append(f"expectedCodexMode must be in {sorted(ALLOWED_CODEX_MODES)}, got {cfg.expected_codex_mode!r}")

    if cfg.expected_routing_judge not in ALLOWED_ROUTING_JUDGES:
        errors.append(
            f"expectedRoutingJudge must be in {sorted(ALLOWED_ROUTING_JUDGES)}, got {cfg.expected_routing_judge!r}"
        )

    if cfg.expected_systemone_state not in ALLOWED_SYSTEMONE_STATES:
        errors.append(
            f"expectedSystemOneState must be in {sorted(ALLOWED_SYSTEMONE_STATES)}, got {cfg.expected_systemone_state!r}"
        )

    if cfg.expected_route_tier not in ALLOWED_ROUTE_TIERS:
        errors.append(
            f"expectedRouteTier must be in {sorted(ALLOWED_ROUTE_TIERS)}, got {cfg.expected_route_tier!r}"
        )

    if cfg.responses_model and (
        len(cfg.responses_model) > 128 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in cfg.responses_model)
    ):
        errors.append(f"responsesModel has invalid characters or length: {cfg.responses_model!r}")

    if cfg.delegated_actor_public_key_file and not Path(cfg.delegated_actor_public_key_file).is_file():
        errors.append(f"delegatedActorPublicKeyFile does not exist: {cfg.delegated_actor_public_key_file}")

    if cfg.desktop_enabled and not cfg.connect_url and not cfg.allow_skip_connect_portal:
        errors.append(
            "connectUrl is required in --desktop mode for upfront Connect Portal & Silent SSO verification "
            "(or explicitly set allowSkipConnectPortal: true)"
        )

    if cfg.gateway_loopback_url:
        try:
            _gs, ghost, _gp, _go, _gpath, _gtls = _parse_terminal_url(cfg.gateway_loopback_url)
            if not _is_loopback_host(ghost):
                errors.append(
                    f"gatewayLoopbackUrl must target a loopback host (127.0.0.1/::1/localhost), got {ghost!r}"
                )
        except ValueError as exc:
            errors.append(str(exc).replace("terminalUrl", "gatewayLoopbackUrl"))

    if cfg.git_credential_endpoint:
        try:
            _cs, chost, _cp, _co, _cpath, _ctls = _parse_terminal_url(cfg.git_credential_endpoint)
            if not _is_loopback_host(chost):
                errors.append(
                    f"gitCredentialEndpoint must target a loopback host (127.0.0.1/::1/localhost), got {chost!r}"
                )
        except ValueError as exc:
            errors.append(str(exc).replace("terminalUrl", "gitCredentialEndpoint"))

    return errors


def _parse_user_block(raw: Any, label: str) -> UserCredentialSpec:
    if not isinstance(raw, dict):
        raise ValueError(f"{label} must be a YAML mapping")
    for bad in sorted(set(raw.keys()) & FORBIDDEN_LITERAL_SECRET_KEYS):
        raise ValueError(
            f"{label}.{bad} literal secret is forbidden in config YAML; use passwordEnv or cookieEnv"
        )
    extra = sorted(set(raw.keys()) - ALLOWED_USER_KEYS)
    if extra:
        raise ValueError(f"unexpected key(s) in {label}: {extra}")
    return UserCredentialSpec(
        username=str(raw.get("username") or "").strip(),
        password_env=str(raw.get("passwordEnv") or "").strip(),
        cookie_env=str(raw.get("cookieEnv") or "").strip(),
        email=str(raw.get("email") or "").strip(),
    )


def load_probe_config(path: Path, *, force_desktop: bool = False) -> TerminalProbeConfig:
    """Loads and validates a `terminal-acceptance-probe/v1` YAML configuration file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("probe configuration root must be a YAML mapping")
    for bad_top in sorted(set(raw.keys()) & FORBIDDEN_LITERAL_SECRET_KEYS):
        raise ValueError(f"top-level literal secret {bad_top!r} is forbidden in probe config YAML")
    extra = sorted(set(raw.keys()) - ALLOWED_TOP_KEYS)
    if extra:
        raise ValueError(f"unexpected top-level key(s) in probe config: {extra}")
    if raw.get("schema") != PROBE_SCHEMA:
        raise ValueError(f"schema must be {PROBE_SCHEMA!r}, got {raw.get('schema')!r}")

    user_a = _parse_user_block(raw.get("userA"), "userA")
    user_b = _parse_user_block(raw.get("userB"), "userB")

    ca_raw = str(raw.get("caFile") or "").strip()
    allow_http_only_raw = raw.get("allowHttpOnly", False)
    if not isinstance(allow_http_only_raw, bool):
        raise ValueError(f"allowHttpOnly must be a boolean, got {allow_http_only_raw!r}")
    wipe_pvcs_raw = raw.get("wipeTestPvcsOnCleanup", False)
    if not isinstance(wipe_pvcs_raw, bool):
        raise ValueError(f"wipeTestPvcsOnCleanup must be a boolean, got {wipe_pvcs_raw!r}")
    skip_portal_raw = raw.get("allowSkipConnectPortal", False)
    if not isinstance(skip_portal_raw, bool):
        raise ValueError(f"allowSkipConnectPortal must be a boolean, got {skip_portal_raw!r}")
    skip_inpod_raw = raw.get("allowSkipInPodChecks", False)
    if not isinstance(skip_inpod_raw, bool):
        raise ValueError(f"allowSkipInPodChecks must be a boolean, got {skip_inpod_raw!r}")

    desktop_url = str(raw.get("desktopUrl") or "").strip()
    # Require explicit --desktop (force_desktop=True) so `make probe-terminal` never silently switches modes.
    desktop_enabled = bool(force_desktop)
    cfg = TerminalProbeConfig(
        terminal_url=str(raw.get("terminalUrl") or "").strip(),
        user_a=user_a,
        user_b=user_b,
        sibling_path=str(raw.get("siblingPath") or "").strip(),
        ca_file=ca_raw or None,
        terminal_namespace=str(raw.get("terminalNamespace") or "").strip(),
        allow_http_only=allow_http_only_raw,
        kubeconfig=str(raw.get("kubeconfig") or "").strip(),
        label_prefix=str(raw.get("labelPrefix") or "workspace.example.invalid").strip(),
        expected_runtime_class=str(raw.get("expectedRuntimeClass") or "").strip(),
        expected_warm_pool_size=int(raw.get("expectedWarmPoolSize", 1)),
        timeout_seconds=float(raw.get("timeoutSeconds", 15.0)),
        pool_replenish_timeout_seconds=float(raw.get("poolReplenishTimeoutSeconds", 20.0)),
        desktop_enabled=desktop_enabled,
        desktop_url=desktop_url,
        connect_url=str(raw.get("connectUrl") or "").strip(),
        stream_name=str(raw.get("streamName") or "").strip(),
        unauthorized_stream_name=str(raw.get("unauthorizedStreamName") or "").strip(),
        expected_storage_mode=str(raw.get("expectedStorageMode") or "ephemeral").strip(),
        expected_work_volume_mode=str(raw.get("expectedWorkVolumeMode") or "ephemeral").strip(),
        expected_codex_mode=str(raw.get("expectedCodexMode") or "pod").strip(),
        expected_routing_judge=str(raw.get("expectedRoutingJudge") or "table-only").strip(),
        expected_systemone_state=str(raw.get("expectedSystemOneState") or "absent").strip(),
        expected_route_tier=str(raw.get("expectedRouteTier") or "hosted").strip(),
        responses_model=str(raw.get("responsesModel") or "").strip(),
        expected_git_host=str(raw.get("expectedGitHost") or "").strip(),
        expected_git_repo=str(raw.get("expectedGitRepo") or "").strip(),
        spiffe_trust_domain=str(raw.get("spiffeTrustDomain") or "").strip(),
        gateway_loopback_url=str(raw.get("gatewayLoopbackUrl") or "").strip(),
        delegated_actor_public_key_file=str(raw.get("delegatedActorPublicKeyFile") or "").strip(),
        delegated_actor_hmac_env=str(raw.get("delegatedActorHmacEnv") or "").strip(),
        git_credential_endpoint=str(raw.get("gitCredentialEndpoint") or "").strip(),
        git_credential_token_env=str(raw.get("gitCredentialTokenEnv") or "").strip(),
        wipe_test_pvcs_on_cleanup=wipe_pvcs_raw,
        allow_skip_connect_portal=skip_portal_raw,
        allow_skip_in_pod_checks=skip_inpod_raw,
    )
    errs = validate_probe_config(cfg)
    if errs:
        raise ValueError("; ".join(errs))
    return cfg


class _HostCookieJar:
    """Minimal per-host cookie jar keeping OIDC IdP and apps-login cookies strictly isolated."""

    def __init__(self) -> None:
        self._by_host: dict[str, dict[str, str]] = {}

    def ingest_set_cookie_headers(self, host: str, set_cookies: list[str]) -> None:
        bucket = self._by_host.setdefault(host.lower(), {})
        for raw_line in set_cookies:
            parts = [p.strip() for p in raw_line.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            name, val = parts[0].split("=", 1)
            name = name.strip()
            if not name:
                continue
            expired = False
            for attr in parts[1:]:
                low = attr.lower()
                if (
                    low == "max-age=0"
                    or low.startswith("max-age=-")
                    or (low.startswith("expires=") and "1970" in low)
                ):
                    expired = True
            if expired or val == "":
                bucket.pop(name, None)
            else:
                bucket[name] = val

    def header_for(self, host: str) -> str:
        bucket = self._by_host.get(host.lower(), {})
        return "; ".join(f"{k}={v}" for k, v in bucket.items())

    def set_raw_cookie_header(self, host: str, raw_header: str) -> None:
        bucket = self._by_host.setdefault(host.lower(), {})
        for part in raw_header.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip():
                    bucket[k.strip()] = v.strip()


class _HttpClient:
    """Minimal stdlib HTTP/1.1 + TLS 1.2+ client with explicit redirect control and per-host cookies."""

    def __init__(self, *, ca_file: str | None = None, timeout: float = 15.0) -> None:
        self.timeout = timeout
        self.ssl_ctx = ssl.create_default_context(cafile=ca_file)
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes | dict[str, Any] | None = None,
        jar: _HostCookieJar | None = None,
    ) -> tuple[int, dict[str, list[str]], bytes]:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if not host:
            raise ValueError(f"invalid URL: {url!r}")
        use_tls = parts.scheme.lower() == "https"
        port = parts.port or (443 if use_tls else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        req_hdrs: dict[str, str] = {"Connection": "close"}
        if jar is not None:
            cookie_val = jar.header_for(host)
            if cookie_val:
                req_hdrs["Cookie"] = cookie_val
        if headers:
            req_hdrs.update(headers)

        payload: bytes | None = None
        if isinstance(body, dict):
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            req_hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            payload = body

        if use_tls:
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, context=self.ssl_ctx, timeout=self.timeout
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        try:
            conn.request(method, path, body=payload, headers=req_hdrs)
            resp = conn.getresponse()
            hdrs: dict[str, list[str]] = {}
            for k, v in resp.getheaders():
                hdrs.setdefault(k.lower(), []).append(v)
            raw = resp.read()
            if jar is not None and "set-cookie" in hdrs:
                jar.ingest_set_cookie_headers(host, hdrs["set-cookie"])
            return resp.status, hdrs, raw
        finally:
            conn.close()


def _first_header(hdrs: Mapping[str, list[str]], name: str) -> str:
    vals = hdrs.get(name.lower()) or []
    return vals[0] if vals else ""


def _extract_login_form_action(page_html: str) -> str | None:
    """Extracts the Keycloak login form action URL (`id=kc-form-login`, falling back to first form)."""
    fallback: str | None = None
    for match in FORM_TAG_RE.finditer(page_html):
        tag = match.group(0)
        act_match = ACTION_ATTR_RE.search(tag)
        if not act_match:
            continue
        action_raw = act_match.group(1) or act_match.group(2) or ""
        action = html.unescape(action_raw).strip()
        if not action:
            continue
        if ID_KC_LOGIN_RE.search(tag):
            return action
        if fallback is None:
            fallback = action
    return fallback


def _require_https_if_tls(url: str, *, use_tls: bool, context: str) -> None:
    """Refuses plaintext `http://` redirects or form actions when targeting an `https://` endpoint."""
    if not use_tls:
        return
    scheme = urlsplit(url).scheme.lower()
    if scheme != "https":
        raise RuntimeError(f"refused plaintext scheme downgrade ({scheme!r}) during {context}")


def _strip_url_query(raw_url: str) -> str:
    """Strips query strings and fragments before interpolating any URL into error text or JSON reports."""
    p = urlsplit(raw_url)
    if p.scheme and p.netloc:
        return f"{p.scheme}://{p.netloc}{p.path}"
    return p.path or "<url>"


def _resolve_oidc_redirect_target(
    client: _HttpClient,
    url: str,
    *,
    origin: str,
    use_tls: bool,
    headers: Mapping[str, str] | None = None,
    label: str = "unauthenticated request",
) -> tuple[str, str, str]:
    """Requires HTTP 302 redirect to the OIDC IdP and returns `(scheme, netloc, path)`."""
    tmp_jar = _HostCookieJar()
    status, hdrs, _ = client.request(url, headers=headers, jar=tmp_jar)
    loc = _first_header(hdrs, "location")
    if status != 302 or not loc:
        safe_loc = _strip_url_query(loc) if loc else ""
        raise AssertionError(
            f"{label} ({_strip_url_query(url)}) expected HTTP 302 redirect to OIDC IdP, "
            f"got HTTP {status} (Location={safe_loc!r})"
        )
    target = urljoin(url, loc)
    _require_https_if_tls(target, use_tls=use_tls, context=label)

    # Follow local `/oauth2/` initiation hops (e.g. `/oauth2/start?...`) until the external IdP redirect.
    for _hop in range(4):
        parts = urlsplit(target)
        t_default = 443 if parts.scheme == "https" else 80
        t_port = parts.port or t_default
        t_host_fmt = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else (parts.hostname or "")
        t_origin = f"{parts.scheme}://{t_host_fmt}" if t_port == t_default else f"{parts.scheme}://{t_host_fmt}:{t_port}"
        if t_origin == origin and parts.path.startswith("/oauth2/"):
            st2, hdrs2, _ = client.request(target, jar=tmp_jar)
            loc2 = _first_header(hdrs2, "location")
            if st2 != 302 or not loc2:
                raise AssertionError(
                    f"{label} /oauth2/ hop ({_strip_url_query(target)}) expected HTTP 302 to OIDC IdP, got HTTP {st2}"
                )
            target = urljoin(target, loc2)
            _require_https_if_tls(target, use_tls=use_tls, context=f"{label} /oauth2/ hop")
            continue
        return parts.scheme.lower(), parts.netloc.lower(), parts.path
    raise AssertionError(f"{label} exceeded /oauth2/ redirect hops without reaching OIDC IdP")


def authenticate_via_oidc(
    client: _HttpClient,
    *,
    terminal_url: str,
    origin: str,
    user: UserCredentialSpec,
    env: Mapping[str, str] | None = None,
) -> tuple[_HostCookieJar, dict[str, Any]]:
    """Authenticates one user via apps-login + Keycloak OIDC (or pre-supplied cookie) and returns `/api/me`."""
    _scheme, host, _port, _origin, base_path, use_tls = _parse_terminal_url(terminal_url)
    jar = _HostCookieJar()

    raw_cookie = user.resolve_cookie(env)
    if raw_cookie:
        jar.set_raw_cookie_header(host, raw_cookie)
    else:
        password = user.resolve_password(env)
        if not password:
            raise RuntimeError(
                f"missing credentials for {user.username!r}: set env {user.password_env or user.cookie_env}"
            )
        cur_url = f"{origin}{base_path}/"
        form_action: str | None = None
        form_page_url = cur_url
        for _hop in range(12):
            status, hdrs, body = client.request(cur_url, jar=jar)
            if status in (301, 302, 303, 307, 308):
                loc = _first_header(hdrs, "location")
                if not loc:
                    raise RuntimeError(f"OIDC redirect from {_strip_url_query(cur_url)} missing Location header")
                cur_url = urljoin(cur_url, loc)
                _require_https_if_tls(cur_url, use_tls=use_tls, context="OIDC login redirect")
                continue
            if status == 200:
                form_action = _extract_login_form_action(body.decode("utf-8", errors="replace"))
                form_page_url = cur_url
                break
            raise RuntimeError(
                f"unexpected HTTP {status} during OIDC login initiation at {_strip_url_query(cur_url)}"
            )
        if not form_action:
            raise RuntimeError(f"no OIDC login form found at {_strip_url_query(form_page_url)}")

        post_url = urljoin(form_page_url, form_action)
        _require_https_if_tls(post_url, use_tls=use_tls, context="OIDC login form action")
        form_host = (urlsplit(form_page_url).hostname or "").lower()
        post_parts = urlsplit(post_url)
        if (post_parts.hostname or "").lower() != form_host:
            raise RuntimeError(
                f"refused cross-host OIDC login form action ({post_parts.hostname!r} != {form_host!r})"
            )
        post_default_port = 443 if post_parts.scheme == "https" else 80
        post_port = post_parts.port or post_default_port
        post_host_fmt = f"[{post_parts.hostname}]" if ":" in (post_parts.hostname or "") else (post_parts.hostname or "")
        post_origin = (
            f"{post_parts.scheme}://{post_host_fmt}"
            if post_port == post_default_port
            else f"{post_parts.scheme}://{post_host_fmt}:{post_port}"
        )
        form_body = urlencode(
            {"username": user.username, "password": password, "credentialId": ""}
        ).encode("utf-8")
        status, hdrs, _body = client.request(
            post_url,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": post_origin,
            },
            body=form_body,
            jar=jar,
        )
        if status not in (301, 302, 303, 307, 308):
            raise RuntimeError(
                f"OIDC credential submission for {user.username!r} failed with HTTP {status}"
            )

        next_url = urljoin(post_url, _first_header(hdrs, "location"))
        _require_https_if_tls(next_url, use_tls=use_tls, context="OIDC post-login callback redirect")
        for _hop in range(12):
            status, hdrs, _body = client.request(next_url, jar=jar)
            if status in (301, 302, 303, 307, 308):
                loc = _first_header(hdrs, "location")
                if not loc:
                    break
                next_url = urljoin(next_url, loc)
                _require_https_if_tls(next_url, use_tls=use_tls, context="OIDC callback hop")
                continue
            break

    me_url = f"{origin}{base_path}/api/me"
    st_me, _hdrs_me, raw_me = client.request(me_url, jar=jar)
    if st_me != 200:
        raise RuntimeError(
            f"authenticated GET {me_url} for {user.username!r} returned HTTP {st_me} (expected 200)"
        )
    me_data = json.loads(raw_me.decode("utf-8"))
    if not isinstance(me_data, dict):
        raise RuntimeError("invalid /api/me response payload")
    return jar, me_data


def _ws_wait_control(
    ws: SyncWebSocketClient,
    expected_type: str,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        try:
            msg = ws.recv(timeout=min(0.4, rem))
        except socket.timeout:
            continue
        if msg.opcode == OP_TEXT:
            try:
                data = json.loads(msg.text)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict) and data.get("type") == expected_type:
                return data
    raise AssertionError(f"timed out waiting for WebSocket control frame type={expected_type!r}")


def _ws_wait_output(
    ws: SyncWebSocketClient,
    needle: bytes,
    *,
    timeout: float = 10.0,
) -> bytes:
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
    raise AssertionError(
        f"timed out waiting for PTY output {needle!r}; captured tail={bytes(buf[-240:])!r}"
    )


def _ws_expect_rejected(
    *,
    host: str,
    port: int,
    path: str,
    use_tls: bool,
    ca_file: str | None,
    headers: Mapping[str, str],
    expected_statuses: set[int],
    timeout: float = 10.0,
    label: str = "WebSocket upgrade",
) -> int:
    try:
        ws = SyncWebSocketClient.connect(
            host,
            port,
            path,
            use_tls=use_tls,
            headers=headers,
            timeout=timeout,
            ca_file=ca_file,
        )
    except WebSocketError as exc:
        match = WS_STATUS_RE.search(str(exc))
        if not match:
            raise AssertionError(
                f"{label} failed without parseable HTTP status: {exc}"
            ) from exc
        code = int(match.group(1))
        if code not in expected_statuses:
            raise AssertionError(
                f"{label} returned HTTP {code}, expected one of {sorted(expected_statuses)}"
            ) from exc
        return code
    ws.close(1000, "unexpected success")
    raise AssertionError(
        f"{label} unexpectedly succeeded with 101 Switching Protocols (expected {sorted(expected_statuses)})"
    )


def _kubectl_list_session_pods(cfg: TerminalProbeConfig) -> list[dict[str, Any]]:
    cmd = ["kubectl"]
    if cfg.kubeconfig:
        cmd.extend(["--kubeconfig", cfg.kubeconfig])
    cmd.extend(
        [
            "get",
            "pods",
            "-n",
            cfg.terminal_namespace,
            "-l",
            "component=terminal-session",
            "-o",
            "json",
        ]
    )
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=max(10.0, cfg.timeout_seconds),
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl get pods failed ({proc.returncode}): {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    items = data.get("items") or []
    return [p for p in items if isinstance(p, dict)]


def _read_pipe_chunks(stream: Any, out_q: queue.Queue[bytes]) -> None:
    try:
        while True:
            chunk = os.read(stream.fileno(), 4096)
            if not chunk:
                break
            out_q.put(chunk)
    except OSError:
        pass


def _wait_queue_for(out_q: queue.Queue[bytes], buf: bytearray, needle: bytes, timeout: float) -> bytes:
    if needle in buf:
        return bytes(buf)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        try:
            chunk = out_q.get(timeout=min(0.25, rem))
        except queue.Empty:
            continue
        buf.extend(chunk)
        if needle in buf:
            return bytes(buf)
    raise AssertionError(
        f"timed out waiting for nexus-attach stdout {needle!r}; captured tail={bytes(buf[-240:])!r}"
    )


def run_terminal_probe(
    cfg: TerminalProbeConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> ProbeReport:
    """Executes all 6 real-cluster multi-user terminal acceptance checks with guaranteed teardown."""
    errs = validate_probe_config(cfg)
    if errs:
        raise ValueError("invalid terminal probe config: " + "; ".join(errs))

    _scheme, host, port, origin, base_path, use_tls = _parse_terminal_url(cfg.terminal_url)
    base_url = f"{origin}{base_path}"
    client = _HttpClient(ca_file=cfg.ca_file, timeout=cfg.timeout_seconds)

    checks: list[ProbeCheckResult] = []
    cleanup_errors: list[str] = []
    created_sessions: list[tuple[_HostCookieJar, str]] = []
    start_all = time.monotonic()

    jar_a: _HostCookieJar | None = None
    jar_b: _HostCookieJar | None = None
    me_a: dict[str, Any] = {}
    me_b: dict[str, Any] = {}
    sess_a1: dict[str, Any] = {}
    sess_a2: dict[str, Any] = {}
    sess_b1: dict[str, Any] = {}
    sess_b2: dict[str, Any] = {}

    def _run_step(name: str, fn: Any) -> bool:
        t0 = time.monotonic()
        try:
            details = fn()
            checks.append(
                ProbeCheckResult(
                    name=name,
                    passed=True,
                    duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    details=details or {},
                )
            )
            return True
        except Exception as exc:  # noqa: BLE001
            checks.append(
                ProbeCheckResult(
                    name=name,
                    passed=False,
                    duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            return False

    def _open_browser_ws(jar: _HostCookieJar, session_id: str) -> SyncWebSocketClient:
        ws = SyncWebSocketClient.connect(
            host,
            port,
            f"{base_path}/ws/sessions/{session_id}",
            use_tls=use_tls,
            headers={"Cookie": jar.header_for(host), "Origin": origin},
            timeout=cfg.timeout_seconds,
            ca_file=cfg.ca_file,
        )
        return ws

    def _record_if_created(jar: _HostCookieJar, status: int, raw: bytes) -> None:
        """Tracks any session created unexpectedly by a negative POST so `finally:` never leaks pods."""
        if status == 201:
            try:
                doc = json.loads(raw.decode("utf-8"))
                if isinstance(doc, dict) and doc.get("session_id"):
                    created_sessions.append((jar, str(doc["session_id"])))
            except Exception:  # noqa: BLE001
                pass

    idp_redirect_target: tuple[str, str, str] | None = None

    try:
        # ------------------------------------------------------------------
        # Check 1: Unauthenticated OIDC redirect + X-Forwarded-Uri spoofing
        # ------------------------------------------------------------------
        def _check_1() -> dict[str, Any]:
            nonlocal idp_redirect_target
            idp_redirect_target = _resolve_oidc_redirect_target(
                client,
                f"{base_url}/",
                origin=origin,
                use_tls=use_tls,
                label="unauthenticated GET terminal root",
            )
            api_target = _resolve_oidc_redirect_target(
                client,
                f"{base_url}/api/sessions",
                origin=origin,
                use_tls=use_tls,
                label="unauthenticated GET /api/sessions",
            )
            if api_target != idp_redirect_target:
                raise AssertionError(
                    f"unauthenticated /api/sessions redirected to {api_target!r} != IdP {idp_redirect_target!r}"
                )

            spoof_attach_path = f"{base_path}/ws/attach/tui-deadbeef0001"
            spoof_hdrs = {
                "X-Forwarded-Uri": spoof_attach_path,
                "X-Original-URL": spoof_attach_path,
                "X-Forwarded-User": "spoofed-unauth-admin",
                "X-Forwarded-Preferred-Username": "spoofed-admin",
                "X-Forwarded-Groups": "/spoofed/stream/admin",
            }
            # Must redirect 302 to the exact same OIDC IdP (never reach terminal-broker and return 401/403/200!).
            spoof_api_target = _resolve_oidc_redirect_target(
                client,
                f"{base_url}/api/sessions",
                origin=origin,
                use_tls=use_tls,
                headers=spoof_hdrs,
                label="X-Forwarded-Uri spoofed GET /api/sessions",
            )
            if spoof_api_target != idp_redirect_target:
                raise AssertionError(
                    f"X-Forwarded-Uri spoofed GET /api/sessions redirected to {spoof_api_target!r} != IdP {idp_redirect_target!r}"
                )

            sibling_info: dict[str, Any] = {"configured": False, "mounted": False}
            if cfg.sibling_path:
                sibling_url = f"{origin}{cfg.sibling_path}"
                st_sib_base, _, _ = client.request(sibling_url)
                if st_sib_base == 404:
                    st_sib_spoof, _, _ = client.request(sibling_url, headers=spoof_hdrs)
                    if st_sib_spoof != 404:
                        raise AssertionError(
                            f"X-Forwarded-Uri spoofed GET {sibling_url} returned HTTP {st_sib_spoof} (unauth baseline was 404)"
                        )
                    sibling_info = {"configured": True, "mounted": False, "status": st_sib_spoof}
                else:
                    sib_base_target = _resolve_oidc_redirect_target(
                        client,
                        sibling_url,
                        origin=origin,
                        use_tls=use_tls,
                        label=f"unauthenticated GET sibling {cfg.sibling_path}",
                    )
                    if sib_base_target != idp_redirect_target:
                        raise AssertionError(
                            f"sibling {cfg.sibling_path} redirected to {sib_base_target!r} != IdP {idp_redirect_target!r}"
                        )
                    sib_spoof_target = _resolve_oidc_redirect_target(
                        client,
                        sibling_url,
                        origin=origin,
                        use_tls=use_tls,
                        headers=spoof_hdrs,
                        label=f"X-Forwarded-Uri spoofed GET sibling {cfg.sibling_path}",
                    )
                    if sib_spoof_target != idp_redirect_target:
                        raise AssertionError(
                            f"X-Forwarded-Uri spoofed GET {sibling_url} redirected to {sib_spoof_target!r} != IdP {idp_redirect_target!r}"
                        )
                    sibling_info = {"configured": True, "mounted": True, "status": 302}

            ws_spoof_code = _ws_expect_rejected(
                host=host,
                port=port,
                path=spoof_attach_path,
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={
                    "X-Forwarded-User": "spoofed-unauth-admin",
                    "X-Forwarded-Groups": "/spoofed/stream/admin",
                },
                expected_statuses={302, 401, 403, 404},
                timeout=cfg.timeout_seconds,
                label="unauthenticated /ws/attach/ with spoofed X-Forwarded-* headers",
            )
            return {
                "idpHost": idp_redirect_target[1],
                "unauthRootStatus": 302,
                "unauthApiStatus": 302,
                "spoofTerminalApiStatus": 302,
                "siblingCheck": sibling_info,
                "spoofAttachWsStatus": ws_spoof_code,
            }

        _run_step("auth_gate_and_header_spoof", _check_1)

        # ------------------------------------------------------------------
        # Check 2: Multi-user concurrent TUIs, Pod/tmpfs isolation, cross-user 404
        # ------------------------------------------------------------------
        def _check_2() -> dict[str, Any]:
            nonlocal jar_a, jar_b, me_a, me_b, sess_a1, sess_a2, sess_b1, sess_b2
            jar_a, me_a = authenticate_via_oidc(
                client, terminal_url=cfg.terminal_url, origin=origin, user=cfg.user_a, env=env
            )
            jar_b, me_b = authenticate_via_oidc(
                client, terminal_url=cfg.terminal_url, origin=origin, user=cfg.user_b, env=env
            )
            hash_a = str(me_a.get("owner_sub_hash") or "")
            hash_b = str(me_b.get("owner_sub_hash") or "")
            if not OWNER_HASH_RE.fullmatch(hash_a) or not OWNER_HASH_RE.fullmatch(hash_b):
                raise AssertionError(f"invalid owner_sub_hash format: a={hash_a!r}, b={hash_b!r}")
            if hash_a == hash_b:
                raise AssertionError("userA and userB must have strictly distinct owner_sub_hash values")

            # Post-login authorized-group spoof check: unauthenticated request carrying an ACTUALLY
            # authorized group from userA plus spoofed X-Forwarded-Uri MUST still redirect 302 to IdP!
            authz_groups = me_a.get("groups") or []
            authz_spoof_checked = False
            if authz_groups and idp_redirect_target is not None:
                authz_spoof_target = _resolve_oidc_redirect_target(
                    client,
                    f"{base_url}/api/sessions",
                    origin=origin,
                    use_tls=use_tls,
                    headers={
                        "X-Forwarded-Uri": f"{base_path}/ws/attach/tui-deadbeef0001",
                        "X-Original-URL": f"{base_path}/ws/attach/tui-deadbeef0001",
                        "X-Forwarded-User": "spoofed-real-group-caller",
                        "X-Forwarded-Preferred-Username": "spoofed-real-group",
                        "X-Forwarded-Groups": ",".join(str(g) for g in authz_groups),
                    },
                    label="unauthenticated X-Forwarded-Uri + authorized-group spoof on /api/sessions",
                )
                if authz_spoof_target != idp_redirect_target:
                    raise AssertionError(
                        f"authorized-group spoof redirected to {authz_spoof_target!r} != IdP {idp_redirect_target!r}"
                    )
                authz_spoof_checked = True

            # Client-supplied owner override MUST fail closed with 400.
            st_ovr, _, raw_ovr = client.request(
                f"{base_url}/api/sessions",
                method="POST",
                headers={"Origin": origin},
                body={"title": "spoof-owner", "owner_sub_hash": hash_b},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_ovr, raw_ovr)
            if st_ovr != 400:
                raise AssertionError(f"client owner_sub_hash override returned HTTP {st_ovr}, expected 400")

            def _wait_for_warm_pod(jar: _HostCookieJar, min_ready: int = 1) -> dict[str, Any]:
                snap: dict[str, Any] = {}
                dl = time.monotonic() + cfg.pool_replenish_timeout_seconds
                while time.monotonic() < dl:
                    st_p, _, raw_p = client.request(f"{base_url}/api/pool", jar=jar)
                    if st_p == 200:
                        snap = json.loads(raw_p.decode("utf-8"))
                        if int(snap.get("warm_pool_size") or 0) == 0 or int(snap.get("warm_ready") or 0) >= min_ready:
                            return snap
                    time.sleep(0.1)
                return snap

            def _create(jar: _HostCookieJar, title: str) -> dict[str, Any]:
                # Wait briefly on HTTP 503 if concurrent probe claims outpaced background warm-pool replenishment
                # (e.g. creating 4 sessions against warmPoolSize=3 on a real Kata cluster).
                deadline = time.monotonic() + cfg.pool_replenish_timeout_seconds
                last_st = 0
                last_raw = b""
                while True:
                    st, _, raw = client.request(
                        f"{base_url}/api/sessions",
                        method="POST",
                        headers={"Origin": origin},
                        body={"title": title},
                        jar=jar,
                    )
                    if st == 201:
                        doc = json.loads(raw.decode("utf-8"))
                        created_sessions.append((jar, str(doc["session_id"])))
                        return doc
                    last_st, last_raw = st, raw
                    if st != 503 or time.monotonic() >= deadline:
                        raise AssertionError(
                            f"POST /api/sessions ({title}) returned HTTP {last_st}: {last_raw[:200]!r}"
                        )
                    _wait_for_warm_pod(jar, min_ready=1)
                    time.sleep(0.1)

            sess_a1 = _create(jar_a, "probe-a1")
            sess_a2 = _create(jar_a, "probe-a2")
            sess_b1 = _create(jar_b, "probe-b1")
            sess_b2 = _create(jar_b, "probe-b2")

            all_sessions = (sess_a1, sess_a2, sess_b1, sess_b2)
            sids = [str(s["session_id"]) for s in all_sessions]
            slots = [str(s["slot_id"]) for s in all_sessions]
            if len(set(sids)) != 4:
                raise AssertionError(f"expected 4 distinct session_ids, got {sids}")
            if len(set(slots)) != 4:
                raise AssertionError(f"expected 4 strictly separate pods/slots, got {slots}")

            for s, expected_hash in ((sess_a1, hash_a), (sess_a2, hash_a), (sess_b1, hash_b), (sess_b2, hash_b)):
                if s.get("owner_sub_hash") != expected_hash:
                    raise AssertionError(f"session {s['session_id']} owner_sub_hash mismatch")
                iso = s.get("isolation") or {}
                if iso.get("owner_sub_hash") != expected_hash or iso.get("cross_user_sharing") is not False:
                    raise AssertionError(f"unexpected isolation metadata on {s['session_id']}: {iso}")

            # Verify per-pod isolated tmpfs ($TMPDIR) across a1, a2, and b1 simultaneously.
            nonce = secrets.token_hex(6)
            m_a1 = f"ISO_A1_{nonce}"
            m_a2 = f"ISO_A2_{nonce}"
            m_b1 = f"ISO_B1_{nonce}"

            opened_ws: list[SyncWebSocketClient] = []
            try:
                ws_a1 = _open_browser_ws(jar_a, sess_a1["session_id"])
                opened_ws.append(ws_a1)
                ws_a2 = _open_browser_ws(jar_a, sess_a2["session_id"])
                opened_ws.append(ws_a2)
                ws_b1 = _open_browser_ws(jar_b, sess_b1["session_id"])
                opened_ws.append(ws_b1)

                _ws_wait_control(ws_a1, "ready", timeout=cfg.timeout_seconds)
                _ws_wait_control(ws_a2, "ready", timeout=cfg.timeout_seconds)
                _ws_wait_control(ws_b1, "ready", timeout=cfg.timeout_seconds)

                for ws, tok, ack in (
                    (ws_a1, m_a1, f"WROTE_A1_{nonce}"),
                    (ws_a2, m_a2, f"WROTE_A2_{nonce}"),
                    (ws_b1, m_b1, f"WROTE_B1_{nonce}"),
                ):
                    ws.send_binary(
                        f'printf "%s\\n" "{tok}" > "$TMPDIR/iso_probe.txt" && printf "%s_%s\\n" "{ack[:8]}" "{ack[9:]}"\r'.encode(
                            "utf-8"
                        )
                    )
                    _ws_wait_output(ws, ack.encode("utf-8"), timeout=cfg.timeout_seconds)

                for ws, expected_tok, forbidden_toks, tag in (
                    (ws_a1, m_a1, (m_a2, m_b1), "a1"),
                    (ws_a2, m_a2, (m_a1, m_b1), "a2"),
                    (ws_b1, m_b1, (m_a1, m_a2), "b1"),
                ):
                    ws.send_binary(
                        f'printf "READ_{tag}:%s:END\\n" "$(cat "$TMPDIR/iso_probe.txt")"\r'.encode("utf-8")
                    )
                    out = _ws_wait_output(
                        ws, f"READ_{tag}:{expected_tok}:END".encode("utf-8"), timeout=cfg.timeout_seconds
                    )
                    for bad in forbidden_toks:
                        if bad.encode("utf-8") in out:
                            raise AssertionError(f"cross-pod tmpfs leak detected in {tag}: found {bad}")
            finally:
                for ws in reversed(opened_ws):
                    ws.close()

            # Cross-user list/GET/reset/attach-token/DELETE/WebSocket -> uniform 404!
            st_list_b, _, raw_list_b = client.request(f"{base_url}/api/sessions", jar=jar_b)
            if st_list_b != 200:
                raise AssertionError(f"userB GET /api/sessions returned {st_list_b}")
            b_listed_ids = {s["session_id"] for s in json.loads(raw_list_b).get("sessions", [])}
            if sess_a1["session_id"] in b_listed_ids or sess_a2["session_id"] in b_listed_ids:
                raise AssertionError("userB /api/sessions leaked userA sessions")
            if not {sess_b1["session_id"], sess_b2["session_id"]}.issubset(b_listed_ids):
                raise AssertionError("userB /api/sessions missing its own sessions")

            target_a1 = sess_a1["session_id"]
            for method, suffix in (
                ("GET", f"/api/sessions/{target_a1}"),
                ("POST", f"/api/sessions/{target_a1}/reset"),
                ("POST", f"/api/sessions/{target_a1}/attach-token"),
                ("DELETE", f"/api/sessions/{target_a1}"),
            ):
                st_x, _, _ = client.request(
                    f"{base_url}{suffix}",
                    method=method,
                    headers={"Origin": origin},
                    body={} if method == "POST" else None,
                    jar=jar_b,
                )
                if st_x != 404:
                    raise AssertionError(f"cross-user {method} {suffix} returned HTTP {st_x}, expected uniform 404")

            ws_cross_code = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{base_path}/ws/sessions/{target_a1}",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_b.header_for(host), "Origin": origin},
                expected_statuses={404},
                timeout=cfg.timeout_seconds,
                label="cross-user browser WebSocket /ws/sessions/<other>",
            )

            k8s_check: dict[str, Any] = {"checked": False}
            if cfg.terminal_namespace:
                pods = {p["metadata"]["name"]: p for p in _kubectl_list_session_pods(cfg)}
                lp = cfg.label_prefix
                for s, expected_hash in (
                    (sess_a1, hash_a),
                    (sess_a2, hash_a),
                    (sess_b1, hash_b),
                    (sess_b2, hash_b),
                ):
                    pname = str(s["slot_id"])
                    pod = pods.get(pname)
                    if pod is None:
                        raise AssertionError(
                            f"claimed pod {pname!r} not found in namespace {cfg.terminal_namespace!r}"
                        )
                    lbls = (pod.get("metadata") or {}).get("labels") or {}
                    spec = pod.get("spec") or {}
                    if lbls.get(f"{lp}/warm-pool") != "claimed":
                        raise AssertionError(f"pod {pname} warm-pool label != claimed: {lbls}")
                    if lbls.get(f"{lp}/owner-sub-hash") != expected_hash:
                        raise AssertionError(f"pod {pname} owner-sub-hash mismatch: {lbls}")
                    if lbls.get(f"{lp}/session-id") != s["session_id"]:
                        raise AssertionError(f"pod {pname} session-id mismatch: {lbls}")
                    if spec.get("automountServiceAccountToken") is not False:
                        raise AssertionError(f"pod {pname} must set automountServiceAccountToken=false")
                    if cfg.expected_runtime_class and spec.get("runtimeClassName") != cfg.expected_runtime_class:
                        raise AssertionError(
                            f"pod {pname} runtimeClassName={spec.get('runtimeClassName')!r} != {cfg.expected_runtime_class!r}"
                        )
                k8s_check = {
                    "checked": True,
                    "namespace": cfg.terminal_namespace,
                    "verifiedPods": slots,
                    "runtimeClassName": cfg.expected_runtime_class or None,
                }

            return {
                "userAOwnerHash": hash_a,
                "userBOwnerHash": hash_b,
                "authorizedGroupSpoofChecked": authz_spoof_checked,
                "distinctSessionCount": 4,
                "distinctSlotCount": 4,
                "crossUserWsStatus": ws_cross_code,
                "ownerOverrideStatus": st_ovr,
                "k8sPodVerification": k8s_check,
            }

        ok_multi = _run_step("multi_user_isolation", _check_2)

        # ------------------------------------------------------------------
        # Check 3: Browser WebSocket disconnect/reattach preserves live state
        # ------------------------------------------------------------------
        persist_nonce = secrets.token_hex(6)

        def _check_3() -> dict[str, Any]:
            if not ok_multi or jar_a is None or not sess_a1:
                raise RuntimeError("skipped because multi_user_isolation failed")
            sid = str(sess_a1["session_id"])
            slot_before = str(sess_a1["slot_id"])
            marker = f"PERSIST_{persist_nonce}"

            ws1 = _open_browser_ws(jar_a, sid)
            try:
                ready1 = _ws_wait_control(ws1, "ready", timeout=cfg.timeout_seconds)
                if ready1.get("slot_id") != slot_before:
                    raise AssertionError(f"ready1 slot_id mismatch: {ready1.get('slot_id')} != {slot_before}")
                cmd = (
                    f'export NEXUS_PERSIST_VAR="{marker}"; '
                    f'printf "%s\\n" "{marker}" > "$HOME/persist_probe.txt"; '
                    f'sleep 120 & echo $! > "$HOME/bg_pid.txt"; '
                    f'printf "STATE_SET_%s\\n" "{persist_nonce}"\r'
                )
                ws1.send_binary(cmd.encode("utf-8"))
                _ws_wait_output(ws1, f"STATE_SET_{persist_nonce}".encode("utf-8"), timeout=cfg.timeout_seconds)
            finally:
                ws1.close(1000, "simulated browser disconnect")

            ws2 = _open_browser_ws(jar_a, sid)
            try:
                ready2 = _ws_wait_control(ws2, "ready", timeout=cfg.timeout_seconds)
                if ready2.get("slot_id") != slot_before:
                    raise AssertionError(
                        f"reattach changed slot_id unexpectedly: {ready2.get('slot_id')} != {slot_before}"
                    )
                verify_cmd = (
                    f'kill -0 "$(cat "$HOME/bg_pid.txt")" && '
                    f'printf "ALIVE:%s:%s:OK\\n" "$NEXUS_PERSIST_VAR" "$(cat "$HOME/persist_probe.txt")"\r'
                )
                ws2.send_binary(verify_cmd.encode("utf-8"))
                _ws_wait_output(
                    ws2, f"ALIVE:{marker}:{marker}:OK".encode("utf-8"), timeout=cfg.timeout_seconds
                )
            finally:
                ws2.close(1000, "disconnect check complete")

            return {
                "sessionId": sid,
                "slotId": slot_before,
                "liveProcessAndStatePreserved": True,
            }

        _run_step("disconnect_reattach_persistence", _check_3)

        # ------------------------------------------------------------------
        # Check 4: Throwaway Reset wipes tainted pod, claims fresh warm pod, replenishes pool
        # ------------------------------------------------------------------
        def _check_4() -> dict[str, Any]:
            if not ok_multi or jar_a is None or not sess_a1:
                raise RuntimeError("skipped because multi_user_isolation failed")
            sid = str(sess_a1["session_id"])
            old_slot = str(sess_a1["slot_id"])
            reset_nonce = secrets.token_hex(6)

            ws = _open_browser_ws(jar_a, sid)
            try:
                _ws_wait_control(ws, "ready", timeout=cfg.timeout_seconds)
                # Ensure a dirty file definitely exists before reset even if Check 3 failed earlier.
                ws.send_binary(
                    f'printf "DIRTY_%s\\n" "{reset_nonce}" > "$HOME/dirty_reset.txt" && printf "DIRTY_SET_%s\\n" "{reset_nonce}"\r'.encode(
                        "utf-8"
                    )
                )
                _ws_wait_output(ws, f"DIRTY_SET_{reset_nonce}".encode("utf-8"), timeout=cfg.timeout_seconds)

                # Ensure at least one standing warm pod is ready before measuring Throwaway Reset warm-hit.
                if cfg.expected_warm_pool_size > 0:
                    pre_dl = time.monotonic() + cfg.pool_replenish_timeout_seconds
                    while time.monotonic() < pre_dl:
                        st_pre, _, raw_pre = client.request(f"{base_url}/api/pool", jar=jar_a)
                        if st_pre == 200 and int(json.loads(raw_pre.decode("utf-8")).get("warm_ready") or 0) >= 1:
                            break
                        time.sleep(0.1)

                t_req = time.monotonic()
                st_r, _, raw_r = client.request(
                    f"{base_url}/api/sessions/{sid}/reset",
                    method="POST",
                    headers={"Origin": origin},
                    body={},
                    jar=jar_a,
                )
                rtt_ms = round((time.monotonic() - t_req) * 1000.0, 2)
                if st_r != 200:
                    raise AssertionError(f"POST /api/sessions/{sid}/reset returned HTTP {st_r}: {raw_r[:200]!r}")
                rdata = json.loads(raw_r.decode("utf-8"))
                new_slot = str(rdata.get("slot_id") or "")
                if not new_slot or new_slot == old_slot:
                    raise AssertionError(f"reset did not swap to a fresh pod/slot: old={old_slot}, new={new_slot}")
                if rdata.get("previous_slot_id") != old_slot:
                    raise AssertionError(f"previous_slot_id mismatch: {rdata.get('previous_slot_id')} != {old_slot}")
                if cfg.expected_warm_pool_size > 0 and rdata.get("warm_hit") is not True:
                    raise AssertionError(f"expected warm_hit=true with warmPoolSize>0, got {rdata.get('warm_hit')}")

                reset_evt = _ws_wait_control(ws, "session_reset", timeout=cfg.timeout_seconds)
                if reset_evt.get("slot_id") != new_slot:
                    raise AssertionError(
                        f"session_reset WS event slot_id mismatch: {reset_evt.get('slot_id')} != {new_slot}"
                    )

                # Confirm dirty scratch state from old pod is completely gone in the fresh pod.
                ws.send_binary(
                    f'test ! -e "$HOME/dirty_reset.txt" && test ! -e "$HOME/persist_probe.txt" && printf "CLEAN_WIPED_%s\\n" "{reset_nonce}"\r'.encode(
                        "utf-8"
                    )
                )
                _ws_wait_output(ws, f"CLEAN_WIPED_{reset_nonce}".encode("utf-8"), timeout=cfg.timeout_seconds)
            finally:
                ws.close(1000, "reset check complete")

            sess_a1["slot_id"] = new_slot

            # Poll live /api/pool fail-closed until actual `warm_ready >= expected_ready` (no tautology!).
            pool_snapshot: dict[str, Any] = {}
            got_pool_200 = False
            last_pool_status = 0
            expected_ready = cfg.expected_warm_pool_size
            replenish_deadline = time.monotonic() + cfg.pool_replenish_timeout_seconds
            while time.monotonic() < replenish_deadline:
                st_p, _, raw_p = client.request(f"{base_url}/api/pool", jar=jar_a)
                last_pool_status = st_p
                if st_p == 200:
                    got_pool_200 = True
                    pool_snapshot = json.loads(raw_p.decode("utf-8"))
                    warm_ready = int(pool_snapshot.get("warm_ready") or 0)
                    warm_target = int(pool_snapshot.get("warm_pool_size") or 0)
                    expected_ready = cfg.expected_warm_pool_size if cfg.expected_warm_pool_size > 0 else warm_target
                    if expected_ready == 0 or warm_ready >= expected_ready:
                        break
                time.sleep(0.15)
            else:
                if not got_pool_200:
                    raise AssertionError(
                        f"GET /api/pool never returned HTTP 200 during replenishment wait (last status: {last_pool_status})"
                    )
                if expected_ready > 0:
                    raise AssertionError(
                        f"warm pool did not replenish to live warm_ready >= {expected_ready}: {pool_snapshot}"
                    )

            k8s_reset_verified = False
            if cfg.terminal_namespace:
                lp = cfg.label_prefix
                k8s_deadline = time.monotonic() + cfg.pool_replenish_timeout_seconds
                while True:
                    pods = {p["metadata"]["name"]: p for p in _kubectl_list_session_pods(cfg)}
                    old_pod = pods.get(old_slot)
                    if old_pod is not None and not (old_pod.get("metadata") or {}).get("deletionTimestamp"):
                        raise AssertionError(f"tainted pod {old_slot!r} still running without deletionTimestamp")
                    new_pod = pods.get(new_slot)
                    if new_pod is None:
                        raise AssertionError(f"replacement pod {new_slot!r} missing after reset")
                    lbls = (new_pod.get("metadata") or {}).get("labels") or {}
                    if lbls.get(f"{lp}/warm-pool") != "claimed" or lbls.get(f"{lp}/session-id") != sid:
                        raise AssertionError(f"replacement pod {new_slot!r} labels invalid: {lbls}")
                    ready_warm_pods = [
                        p
                        for p in pods.values()
                        if ((p.get("metadata") or {}).get("labels") or {}).get(f"{lp}/warm-pool") == "ready"
                        and not (p.get("metadata") or {}).get("deletionTimestamp")
                        and (p.get("status") or {}).get("phase") == "Running"
                        and any(
                            isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True"
                            for c in ((p.get("status") or {}).get("conditions") or [])
                        )
                    ]
                    if cfg.expected_warm_pool_size == 0 or len(ready_warm_pods) >= cfg.expected_warm_pool_size:
                        break
                    if time.monotonic() >= k8s_deadline:
                        raise AssertionError(
                            f"warm pool pods in {cfg.terminal_namespace!r} did not replenish to "
                            f"{cfg.expected_warm_pool_size}: found {len(ready_warm_pods)} Ready warm pods"
                        )
                    time.sleep(0.5)
                k8s_reset_verified = True

            return {
                "sessionId": sid,
                "previousSlotId": old_slot,
                "newSlotId": new_slot,
                "warmHit": bool(rdata.get("warm_hit")),
                "brokerResetLatencyMs": rdata.get("reset_latency_ms"),
                "clientRttMs": rtt_ms,
                "poolWarmReady": pool_snapshot.get("warm_ready"),
                "poolWarmProvisioning": pool_snapshot.get("warm_provisioning"),
                "poolWarmTarget": pool_snapshot.get("warm_pool_size"),
                "k8sResetVerified": k8s_reset_verified,
                "podLevelDeletionVerified": k8s_reset_verified,
            }

        _run_step("throwaway_reset", _check_4)

        # ------------------------------------------------------------------
        # Check 5: nexus-attach CLI single-use token (zero cookies) + live PTY I/O + resize
        # ------------------------------------------------------------------
        def _check_5() -> dict[str, Any]:
            if not ok_multi or jar_a is None or not sess_a1:
                raise RuntimeError("skipped because multi_user_isolation failed")
            sid = str(sess_a1["session_id"])
            nonce = secrets.token_hex(6)

            st_tok, _, raw_tok = client.request(
                f"{base_url}/api/sessions/{sid}/attach-token",
                method="POST",
                headers={"Origin": origin},
                body={},
                jar=jar_a,
            )
            if st_tok != 200:
                raise AssertionError(f"POST /api/sessions/{sid}/attach-token returned HTTP {st_tok}")
            tok_data = json.loads(raw_tok.decode("utf-8"))
            attach_token = str(tok_data.get("token") or "")
            if not attach_token:
                raise AssertionError("attach-token endpoint returned empty token")
            expected_ws_path = f"{base_path}/ws/attach/{sid}"
            if tok_data.get("ws_path") != expected_ws_path:
                raise AssertionError(
                    f"attach-token ws_path {tok_data.get('ws_path')!r} != {expected_ws_path!r}"
                )

            # Mint a second token to verify mismatched Origin on /ws/attach/<sid> is rejected (403).
            st_tok2, _, raw_tok2 = client.request(
                f"{base_url}/api/sessions/{sid}/attach-token",
                method="POST",
                headers={"Origin": origin},
                body={},
                jar=jar_a,
            )
            if st_tok2 != 200:
                raise AssertionError(f"second attach-token mint failed with HTTP {st_tok2}")
            tok_origin_test = str(json.loads(raw_tok2.decode("utf-8"))["token"])
            bad_origin_attach_code = _ws_expect_rejected(
                host=host,
                port=port,
                path=expected_ws_path,
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={
                    "X-Nexus-Attach-Token": tok_origin_test,
                    "Origin": "https://evil.example.invalid",
                },
                expected_statuses={403},
                timeout=cfg.timeout_seconds,
                label="/ws/attach/ with mismatched Origin",
            )

            # Co-attach browser WebSocket + real `nexus-attach` CLI (zero cookies!) to the EXACT same session.
            ws_browser = _open_browser_ws(jar_a, sid)
            cli_proc: subprocess.Popen[bytes] | None = None
            try:
                _ws_wait_control(ws_browser, "ready", timeout=cfg.timeout_seconds)

                cmd = [
                    sys.executable,
                    str(NEXUS_ATTACH_PATH),
                    "--url",
                    base_url,
                    "--session",
                    sid,
                    "--token-env",
                    "NEXUS_ATTACH_TOKEN",
                    "--cols",
                    "132",
                    "--rows",
                    "42",
                ]
                if cfg.ca_file:
                    cmd.extend(["--ca-file", cfg.ca_file])

                scrub_env_keys = {
                    "NEXUS_ATTACH_TOKEN",
                    "TERMINAL_PROBE_USER_A_COOKIE",
                    "TERMINAL_PROBE_USER_B_COOKIE",
                    "TERMINAL_PROBE_USER_A_PASSWORD",
                    "TERMINAL_PROBE_USER_B_PASSWORD",
                    cfg.user_a.password_env,
                    cfg.user_a.cookie_env,
                    cfg.user_b.password_env,
                    cfg.user_b.cookie_env,
                }
                cli_env = {k: v for k, v in os.environ.items() if k not in scrub_env_keys}
                cli_env["NEXUS_ATTACH_TOKEN"] = attach_token

                cli_proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=cli_env,
                )
                assert cli_proc.stdin is not None and cli_proc.stdout is not None
                out_q: queue.Queue[bytes] = queue.Queue()
                reader_thread = threading.Thread(
                    target=_read_pipe_chunks, args=(cli_proc.stdout, out_q), daemon=True
                )
                reader_thread.start()
                cli_buf = bytearray()

                # Wait for broker to report the co-attached CLI client on the browser WS!
                deadline = time.monotonic() + cfg.timeout_seconds
                cli_seen = False
                while time.monotonic() < deadline:
                    if cli_proc.poll() is not None:
                        stderr_out = cli_proc.stderr.read().decode("utf-8", errors="replace") if cli_proc.stderr else ""
                        raise AssertionError(
                            f"nexus-attach exited early ({cli_proc.returncode}): {stderr_out}"
                        )
                    try:
                        msg = ws_browser.recv(timeout=0.25)
                    except socket.timeout:
                        continue
                    if msg.opcode == OP_TEXT:
                        try:
                            evt = json.loads(msg.text)
                        except json.JSONDecodeError:
                            continue
                        if evt.get("type") == "clients" and any(
                            c.get("kind") == "cli" for c in (evt.get("clients") or [])
                        ):
                            cli_seen = True
                            break
                if not cli_seen:
                    raise AssertionError("browser WS did not observe co-attached CLI client")

                # 1) CLI -> PTY -> wait up to ~3s for async resize delivery, then verify (42 132) + output on BOTH CLI and browser!
                cli_cmd = (
                    'i=0; while [ "$i" -lt 30 ]; do '
                    'sz="$(stty size)"; [ "$sz" = "42 132" ] && break; '
                    'i=$((i + 1)); sleep 0.1 2>/dev/null || sleep 1; done; '
                    f'printf "CLI_RESIZE:%s:TX_%s\\n" "$(stty size)" "{nonce}"\r'
                ).encode("utf-8")
                cli_proc.stdin.write(cli_cmd)
                cli_proc.stdin.flush()

                expected_cli_line = f"CLI_RESIZE:42 132:TX_{nonce}".encode("utf-8")
                _wait_queue_for(out_q, cli_buf, expected_cli_line, cfg.timeout_seconds)
                _ws_wait_output(ws_browser, expected_cli_line, timeout=cfg.timeout_seconds)

                # 2) Browser -> PTY -> verify output observed on CLI stdout (bidirectional)!
                ws_browser.send_binary(
                    f'printf "BROWSER_TO_CLI_%s\\n" "{nonce}"\r'.encode("utf-8")
                )
                _wait_queue_for(
                    out_q, cli_buf, f"BROWSER_TO_CLI_{nonce}".encode("utf-8"), cfg.timeout_seconds
                )
            finally:
                ws_browser.close(1000, "cli co-attach check complete")
                if cli_proc is not None:
                    if cli_proc.poll() is None:
                        cli_proc.terminate()
                        try:
                            cli_proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            cli_proc.kill()
                            cli_proc.wait(timeout=3.0)
                    for pipe in (cli_proc.stdin, cli_proc.stdout, cli_proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except Exception:  # noqa: BLE001
                                pass

            # Single-use token replay MUST fail closed with 401!
            replay_code = _ws_expect_rejected(
                host=host,
                port=port,
                path=expected_ws_path,
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"X-Nexus-Attach-Token": attach_token},
                expected_statuses={401},
                timeout=cfg.timeout_seconds,
                label="replayed single-use attach token on /ws/attach/",
            )

            return {
                "sessionId": sid,
                "wsPath": expected_ws_path,
                "verifiedResize": "42x132",
                "bidirectionalCoAttach": True,
                "singleUseReplayStatus": replay_code,
                "mismatchedOriginAttachStatus": bad_origin_attach_code,
            }

        _run_step("native_attach_cli", _check_5)

        # ------------------------------------------------------------------
        # Check 6: CSWSH & CSRF Origin enforcement (403 on missing/mismatched Origin)
        # ------------------------------------------------------------------
        def _check_6() -> dict[str, Any]:
            if not ok_multi or jar_a is None or not sess_a1:
                raise RuntimeError("skipped because multi_user_isolation failed")
            sid = str(sess_a1["session_id"])

            st_no_orig, _, raw_no_orig = client.request(
                f"{base_url}/api/sessions",
                method="POST",
                body={},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_no_orig, raw_no_orig)
            if st_no_orig != 403:
                raise AssertionError(
                    f"POST /api/sessions without Origin/X-Requested-With returned HTTP {st_no_orig}, expected 403"
                )

            st_bad_orig, _, raw_bad_orig = client.request(
                f"{base_url}/api/sessions",
                method="POST",
                headers={"Origin": "https://attacker.example.invalid"},
                body={},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_bad_orig, raw_bad_orig)
            if st_bad_orig != 403:
                raise AssertionError(
                    f"POST /api/sessions with mismatched Origin returned HTTP {st_bad_orig}, expected 403"
                )

            ws_no_orig = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{base_path}/ws/sessions/{sid}",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_a.header_for(host)},
                expected_statuses={403},
                timeout=cfg.timeout_seconds,
                label="browser WebSocket /ws/sessions/ without Origin",
            )

            ws_bad_orig = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{base_path}/ws/sessions/{sid}",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={
                    "Cookie": jar_a.header_for(host),
                    "Origin": "https://other-stream.example.invalid",
                },
                expected_statuses={403},
                timeout=cfg.timeout_seconds,
                label="browser WebSocket /ws/sessions/ with cross-stream Origin",
            )

            return {
                "postMissingOriginStatus": st_no_orig,
                "postMismatchedOriginStatus": st_bad_orig,
                "wsMissingOriginStatus": ws_no_orig,
                "wsMismatchedOriginStatus": ws_bad_orig,
            }

        _run_step("cswsh_origin_defense", _check_6)
    finally:
        # Guaranteed teardown of every session created during the probe.
        for jar, sid in reversed(created_sessions):
            try:
                st_del, _, _ = client.request(
                    f"{base_url}/api/sessions/{sid}",
                    method="DELETE",
                    headers={"Origin": origin},
                    jar=jar,
                )
                if st_del not in (200, 404):
                    cleanup_errors.append(f"DELETE /api/sessions/{sid} returned HTTP {st_del}")
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"DELETE /api/sessions/{sid} error: {exc}")

    total_ms = (time.monotonic() - start_all) * 1000.0
    all_passed = all(c.passed for c in checks) and not cleanup_errors and len(checks) == 6
    return ProbeReport(
        schema=PROBE_SCHEMA,
        target_url=cfg.terminal_url,
        passed=all_passed,
        total_duration_ms=total_ms,
        checks=checks,
        cleanup_errors=cleanup_errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m harness.probes.terminal",
        description="Real-cluster multi-user acceptance probe for Nexus interactive terminal and hybrid desktop workbenches.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-config", help="Validate a probe YAML config offline (zero network calls).")
    p_val.add_argument("--config", required=True, type=Path, help="Path to terminal-acceptance-probe/v1 YAML file")
    p_val.add_argument(
        "--desktop",
        action="store_true",
        help="Validate configuration for the opt-in Hybrid Desktop E2E acceptance checks (WS-UX-4e).",
    )

    p_run = sub.add_parser("run", help="Run live multi-user acceptance checks against a real cluster.")
    p_run.add_argument("--config", required=True, type=Path, help="Path to terminal-acceptance-probe/v1 YAML file")
    p_run.add_argument(
        "--desktop",
        action="store_true",
        help="Run the 6 Hybrid Desktop E2E acceptance checks (Connect Portal, COOP/COEP, Wisp/9p/HANDOVER, isolation, downstream identity).",
    )
    p_run.add_argument("--evidence", type=Path, default=None, help="Optional JSON file path to write probe report")

    args = parser.parse_args(argv)
    try:
        cfg = load_probe_config(args.config, force_desktop=bool(args.desktop))
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "validate-config":
        summary: dict[str, Any] = {
            "valid": True,
            "schema": PROBE_SCHEMA,
            "terminalUrl": cfg.terminal_url,
            "desktopEnabled": cfg.desktop_enabled,
        }
        if cfg.desktop_enabled:
            summary["desktopUrl"] = cfg.desktop_url or (f"{_parse_terminal_url(cfg.terminal_url)[3]}/desktop/")
            if cfg.connect_url:
                summary["connectUrl"] = cfg.connect_url
        print(json.dumps(summary))
        return 0

    if cfg.desktop_enabled:
        from .desktop_probe import run_desktop_probe

        report = run_desktop_probe(cfg)
    else:
        report = run_terminal_probe(cfg)
    rendered = json.dumps(report.to_dict(), indent=2, sort_keys=True)
    if args.evidence is not None:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
