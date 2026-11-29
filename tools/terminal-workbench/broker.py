#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Per-Stream multi-person isolated Terminal Broker HTTP + RFC 6455 WebSocket server."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass, field
import html
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import stat
import sys
import time
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from auth import (  # noqa: E402
    AuthError,
    Authenticator,
    DEV_DEMO_PERSONAS,
    VerifiedIdentity,
    is_strict_loopback_host,
    reject_client_owner_override,
    validate_dev_login_bind,
    validate_same_origin,
)
from backends import (  # noqa: E402
    ClientAttachment,
    DEFAULT_COLS,
    DEFAULT_ROWS,
    LocalPtyBackend,
    LocalTmuxBackend,
    RuntimeBackend,
    SlotHandle,
)
from k8s_backend import KubernetesWarmPoolBackend, SessionPodConfig  # noqa: E402
from session_agent import AGENT_DEFAULT_PORT  # noqa: E402
from ws_protocol import (  # noqa: E402
    AsyncWebSocketServerConn,
    OP_BINARY,
    OP_TEXT,
    WS_CLOSE_TIMEOUT_SECONDS,
    WS_DRAIN_TIMEOUT_SECONDS,
    WebSocketClosed,
    WebSocketError,
    compute_accept_key,
    validate_ws_upgrade_headers,
)


def _is_missing_desktop_package(exc: ImportError, package: str | None = None) -> bool:
    if not isinstance(exc, ModuleNotFoundError):
        return False
    allowed = {"desktop"}
    if package:
        allowed.add(f"{package}.desktop")
    return exc.name in allowed


_DESKTOP_AVAILABLE = False
DELEGATED_ACTOR_HEADER = "X-Nexus-Delegated-Actor"
TAB_TOKEN_MAX_TTL_SECONDS = 300
FORBIDDEN_GIT_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "git_author_name",
        "git_author_email",
        "git_committer_name",
        "git_committer_email",
        "git-author-name",
        "git-author-email",
        "git-committer-name",
        "git-committer-email",
        "x-git-author-name",
        "x-git-author-email",
        "x-git-committer-name",
        "x-git-committer-email",
        "x_git_author_name",
        "x_git_author_email",
        "x_git_committer_name",
        "x_git_committer_email",
        "author_name",
        "author_email",
        "author-name",
        "author-email",
        "committer_name",
        "committer_email",
        "committer-name",
        "committer-email",
        "override_author",
        "override_email",
        "override-author",
        "override-email",
    }
)


class _StandaloneDesktopError(Exception):
    def __init__(self, status: int = 400, code: str = "unavailable", message: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


DelegatedActorError: type[Exception] = _StandaloneDesktopError
TabGatewayTokenError: type[Exception] = _StandaloneDesktopError
GitIdentityError: type[Exception] = _StandaloneDesktopError
GitPushGrantError: type[Exception] = _StandaloneDesktopError
PvcError: type[Exception] = _StandaloneDesktopError
PvcNotFoundError: type[Exception] = _StandaloneDesktopError
StoragePolicyError: type[Exception] = _StandaloneDesktopError

DelegatedActorSigner: Any = None
extract_unverified_exp: Any = None
load_delegated_actor_signer_from_file: Any = None
TabGatewayTokenManager: Any = None
allowed_paths_for_route_tier: Any = None
generate_agent_configs: Any = None
is_strict_loopback_ip: Any = None
GitPushGrantManager: Any = None
LoopbackGitCredentialServer: Any = None
build_git_credential_config: Any = None
build_git_identity_env: Any = None
DesktopStoragePolicy: Any = None
enforce_desktop_storage_policy: Any = None
LockedTabGatewayWispStream: Any = None
OnStreamCloseAsync: Any = Any
OnStreamDataAsync: Any = Any
TAB_ALLOWED_DESTINATIONS: Any = None
WispMuxManager: Any = None
WispMuxSession: Any = None
WispUpstreamStream: Any = None
build_agent_ws_stream_factory: Any = None
build_local_stream_factory: Any = None
compute_handover_seconds: Any = None
serve_wisp_connection: Any = None

_desktop_pkg_present = False
try:
    import desktop as _desktop_pkg  # noqa: E402, F401

    _desktop_pkg_present = True
except ImportError as _desktop_err:
    if not _is_missing_desktop_package(_desktop_err, __package__):
        raise

if _desktop_pkg_present:
    from desktop.delegated_actor import (  # noqa: E402
        DELEGATED_ACTOR_HEADER,
        DelegatedActorError,
        DelegatedActorSigner,
        extract_unverified_exp,
        load_delegated_actor_signer_from_file,
    )
    from desktop.gateway_bridge import (  # noqa: E402
        TAB_TOKEN_MAX_TTL_SECONDS,
        TabGatewayTokenError,
        TabGatewayTokenManager,
        allowed_paths_for_route_tier,
        generate_agent_configs,
        is_strict_loopback_ip,
    )
    from desktop.git_credential import (  # noqa: E402
        FORBIDDEN_GIT_OVERRIDE_KEYS,
        GitIdentityError,
        GitPushGrantError,
        GitPushGrantManager,
        LoopbackGitCredentialServer,
        build_git_credential_config,
        build_git_identity_env,
    )
    from desktop.pvc_manager import PvcError, PvcNotFoundError  # noqa: E402
    from desktop.storage_guard import (  # noqa: E402
        DesktopStoragePolicy,
        StoragePolicyError,
        enforce_desktop_storage_policy,
    )
    from desktop.wisp_mux import (  # noqa: E402
        LockedTabGatewayWispStream,
        OnStreamCloseAsync,
        OnStreamDataAsync,
        TAB_ALLOWED_DESTINATIONS,
        WispMuxManager,
        WispMuxSession,
        WispUpstreamStream,
        build_agent_ws_stream_factory,
        build_local_stream_factory,
        compute_handover_seconds,
        serve_wisp_connection,
    )

    _DESKTOP_AVAILABLE = True

UI_DIR = Path(__file__).resolve().parent / "ui"
DESKTOP_UI_DIR = Path(__file__).resolve().parent / "desktop" / "ui"
DEFAULT_DESKTOP_STATIC_DIR = Path(__file__).resolve().parent / "desktop" / "static"
SESSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
SAFE_HOST_HEADER_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?$"
)
# Reject duplicate security-critical headers and Transfer-Encoding (HTTP smuggling guard — H5).
SINGLETON_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "authorization",
        "origin",
        "sec-fetch-site",
        "cookie",
        "x-forwarded-proto",
        "x-forwarded-user",
        "x-forwarded-email",
        "x-forwarded-preferred-username",
        "x-forwarded-groups",
        "x-nexus-attach-token",
    }
)
MAX_HTTP_BODY_BYTES = 65536
MAX_CLIENTS_PER_SESSION = 8
MAX_WS_LIFETIME_SECONDS_LIMIT = 900  # 15m cap matching apps-login --cookie-expire=15m (SPEC.md §5.10)

STATIC_ASSETS: dict[str, tuple[str, str]] = {
    "/assets/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/assets/terminal.js": ("terminal.js", "application/javascript; charset=utf-8"),
    "/assets/styles.css": ("styles.css", "text/css; charset=utf-8"),
}

# Narrow CSP: 'self' covers same-origin HTTP and WebSocket upgrades in CSP3 (M5).
STRICT_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# Hybrid Desktop CSP scoped strictly to <desktop.path>* (allows Wasm compilation + Blob workers, zero external origins, zero unsafe-inline).
DESKTOP_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self' data: blob:; "
    "font-src 'self'; "
    "worker-src 'self' blob:; "
    "child-src 'self' blob:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# Same-origin static runtime bundle CSP strictly scoped to <desktop.path>static/*:
# permits framing ONLY by the same-origin <desktop.path>/ shell (`frame-ancestors 'self'`),
# keeps `script-src 'self' 'wasm-unsafe-eval'` (zero unsafe-inline/unsafe-eval) and `connect-src 'self'`.
# `style-src-attr 'unsafe-inline'` allows `@wterm/dom` ANSI span style attributes while keeping
# `style-src 'self'` (blocking inline `<style>` tags).
DESKTOP_STATIC_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; "
    "style-src-attr 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "manifest-src 'self'; "
    "worker-src 'self' blob:; "
    "child-src 'self' blob:; "
    "frame-src 'self' blob:; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)

DESKTOP_UI_ASSETS: dict[str, tuple[str, str]] = {
    "/assets/desktop.js": ("desktop.js", "application/javascript; charset=utf-8"),
    "/assets/desktop.css": ("desktop.css", "text/css; charset=utf-8"),
}

DESKTOP_STATIC_MIME: dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".wasm": "application/wasm",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".erofs": "application/octet-stream",
    ".ext4": "application/octet-stream",
    ".bin": "application/octet-stream",
    ".img": "application/octet-stream",
    ".tar": "application/x-tar",
    ".gz": "application/gzip",
    ".zst": "application/zstd",
}

DESKTOP_STATIC_CHUNK_BYTES = 256 * 1024


def _parse_single_byte_range(range_header: str, total_size: int) -> tuple[int, int] | None | str:
    """Parses a single RFC 9110 `Range: bytes=...` header.

    Returns:
      - `(start, end)` inclusive byte indices for a satisfiable single byte range,
      - `"unsatisfiable"` when the range is syntactically invalid or outside `[0, total_size)`,
      - `None` when the unit is not `bytes=` or multiple ranges are requested (caller serves 200 OK).
    """
    raw = range_header.strip()
    if not raw.lower().startswith("bytes="):
        return None
    spec = raw[6:].strip()
    if not spec or "," in spec:
        return None
    if "-" not in spec:
        return "unsatisfiable"
    if total_size <= 0:
        return "unsatisfiable"
    start_s, end_s = spec.split("-", 1)
    start_s = start_s.strip()
    end_s = end_s.strip()
    if not start_s and not end_s:
        return "unsatisfiable"
    if not start_s:
        # Suffix range: bytes=-N (bound digit length before int() to prevent Python 3.11+ DoS ValueError).
        if not (end_s.isascii() and end_s.isdigit()):
            return "unsatisfiable"
        norm_end = end_s.lstrip("0") or "0"
        if norm_end == "0":
            return "unsatisfiable"
        if len(norm_end) > 19:
            return (0, total_size - 1)
        suffix = int(norm_end)
        start = max(0, total_size - suffix)
        return (start, total_size - 1)
    if not (start_s.isascii() and start_s.isdigit()):
        return "unsatisfiable"
    norm_start = start_s.lstrip("0") or "0"
    if len(norm_start) > 19:
        return "unsatisfiable"
    start = int(norm_start)
    if start >= total_size:
        return "unsatisfiable"
    if not end_s:
        return (start, total_size - 1)
    if not (end_s.isascii() and end_s.isdigit()):
        return "unsatisfiable"
    norm_end = end_s.lstrip("0") or "0"
    if len(norm_end) > 19:
        return (start, total_size - 1)
    end = int(norm_end)
    if end < start:
        return "unsatisfiable"
    return (start, min(end, total_size - 1))


def _etag_matches_if_none_match(header_value: str, strong_etag: str) -> bool:
    """Evaluates RFC 9110 §13.1.2 weak comparison for `If-None-Match`."""
    raw = header_value.strip()
    if not raw:
        return False
    if raw == "*":
        return True
    for part in raw.split(","):
        cand = part.strip()
        if cand.startswith("W/"):
            cand = cand[2:].strip()
        if cand == strong_etag:
            return True
    return False

ALLOWED_DESKTOP_STORAGE_MODES: frozenset[str] = frozenset({"ephemeral", "browser-cache"})
ALLOWED_DESKTOP_ROUTING_JUDGES: frozenset[str] = frozenset({"table-only", "gateway-systemone"})
ALLOWED_DESKTOP_CODEX_MODES: frozenset[str] = frozenset({"pod", "tab"})
ALLOWED_DESKTOP_WORK_VOLUME_MODES: frozenset[str] = frozenset({"ephemeral", "persistent-per-user"})


class _BadRequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class ConnectedClient:
    client_id: str
    kind: str  # "browser" | "cli"
    ws: AsyncWebSocketServerConn
    attachment: ClientAttachment | None = None
    cols: int = DEFAULT_COLS
    rows: int = DEFAULT_ROWS
    connected_at: float = field(default_factory=time.time)
    resetting: bool = False
    out_queue: asyncio.Queue[bytes | None] = field(default_factory=lambda: asyncio.Queue(maxsize=256))


@dataclass
class ManagedSession:
    session_id: str
    title: str
    owner_sub_hash: str
    owner_username: str
    slot: SlotHandle
    created_at: float
    last_activity_at: float
    claim_latency_ms: float
    warm_hit: bool
    reset_count: int = 0
    last_reset_ms: float | None = None
    git_identity: dict[str, str] | None = None
    git_cred_server: LoopbackGitCredentialServer | None = None
    git_loopback_secret: str = ""
    actor_refresh_task: asyncio.Task[None] | None = None
    closed: bool = False
    clients: dict[str, ConnectedClient] = field(default_factory=dict)
    pending_wisp_connects: int = 0
    op_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def to_public_dict(self, label_prefix: str = "nexus.workspace") -> dict[str, object]:
        return {
            "session_id": self.session_id,
            "title": self.title,
            "owner_sub_hash": self.owner_sub_hash,
            "owner_username": self.owner_username,
            "slot_id": self.slot.slot_id,
            "backend": self.slot.backend,
            "created_at": self.created_at,
            "last_activity_at": self.last_activity_at,
            "claim_latency_ms": self.claim_latency_ms,
            "warm_hit": self.warm_hit,
            "reset_count": self.reset_count,
            "last_reset_ms": self.last_reset_ms,
            "attached_clients": [
                {"client_id": c.client_id, "kind": c.kind, "cols": c.cols, "rows": c.rows}
                for c in self.clients.values()
            ],
            "isolation": self.slot.isolation_metadata(label_prefix=label_prefix),
        }


def _render_dev_login_html(base_path: str, error_msg: str = "") -> bytes:
    """Renders a strict-CSP zero-inline-JS dark-mode persona picker for loopback `--dev-login`."""
    prefix = base_path.rstrip("/")
    err_html = f'<div class="login-error">{html.escape(error_msg)}</div>' if error_msg else ""
    cards: list[str] = []
    for p in DEV_DEMO_PERSONAS.values():
        groups_text = ", ".join(p.groups)
        cards.append(
            '<form method="POST" action="'
            + html.escape(f"{prefix}/login")
            + '" class="persona-form">'
            + '<input type="hidden" name="persona" value="'
            + html.escape(p.persona_id)
            + '">'
            + '<button type="submit" class="persona-card">'
            + '<div class="persona-head">'
            + f'<span class="persona-name">{html.escape(p.display_name)}</span>'
            + f'<span class="persona-role">{html.escape(p.role)}</span>'
            + "</div>"
            + f'<div class="persona-meta">username: {html.escape(p.username)} · groups: {html.escape(groups_text)}</div>'
            + "</button></form>"
        )
    page = (
        "<!DOCTYPE html>\n"
        '<html lang="en" data-theme="dark">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>Nexus Terminal Workbench — Local Dev Sign-In</title>\n"
        f'<link rel="stylesheet" href="{html.escape(prefix)}/assets/styles.css">\n'
        "</head>\n<body class=\"login-body\">\n"
        '<main class="login-shell">\n'
        '  <div class="login-badge">LOOPBACK DEV SSO MODE · 127.0.0.1 ONLY</div>\n'
        "  <h1>Nexus Terminal Workbench</h1>\n"
        '  <p class="login-sub">Select an invented demo persona to test per-person multi-user isolation '
        "(separate isolated sessions, 0700 scratch dirs, and owner_sub_hash boundaries) in the same broker.</p>\n"
        f"  {err_html}\n"
        '  <div class="persona-grid">\n'
        + "\n".join(cards)
        + "\n  </div>\n"
        '  <p class="login-foot">Production cluster mode authenticates strictly via apps-login '
        "<code>X-Forwarded-User</code> headers and disables this page.</p>\n"
        "</main>\n</body>\n</html>\n"
    )
    return page.encode("utf-8")


_CONNECT_URL_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _validate_connect_url(raw: str, *, allow_loopback_http: bool = False) -> str:
    """Validates optional Connect Portal URL (`https://...`, safe relative `/...`, or loopback HTTP in dev)."""
    val = (raw or "").strip()
    if not val:
        return ""
    if len(val) > 512 or any(ord(c) <= 0x20 or ord(c) == 0x7F or c in "\"'<>\\?#" for c in val):
        raise ValueError(f"invalid connect_url {raw!r}: contains control, whitespace, query, fragment, or unsafe characters")
    if val.startswith("/"):
        if val.startswith("//") or ".." in val.split("/"):
            raise ValueError(f"invalid relative connect_url {raw!r}")
        return val
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"connect_url must not contain credentials: {raw!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"connect_url must not contain query or fragment: {raw!r}")
    if ".." in parsed.path.split("/"):
        raise ValueError(f"connect_url path must not contain '..' segments: {raw!r}")
    host = parsed.hostname
    if not host:
        raise ValueError(f"connect_url missing host: {raw!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid connect_url port: {raw!r}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"connect_url port must be in 1..65535: {raw!r}")
    if scheme == "https":
        if len(host) > 253 or not _CONNECT_URL_HOST_RE.fullmatch(host):
            raise ValueError(f"connect_url host must use valid RFC 1123 labels: {raw!r}")
        return val
    if scheme == "http" and allow_loopback_http and is_strict_loopback_host(host):
        return val
    raise ValueError(f"connect_url must use https:// or a safe relative path, got {raw!r}")


class TerminalBroker:
    """Asyncio HTTP/1.1 + RFC 6455 WebSocket broker enforcing strict per-person terminal isolation."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 7681,
        backend: RuntimeBackend,
        authenticator: Authenticator,
        max_sessions_per_user: int = 4,
        max_total_sessions: int = 16,
        idle_timeout_minutes: int = 60,
        max_ws_lifetime_seconds: int = MAX_WS_LIFETIME_SECONDS_LIMIT,
        ws_drain_timeout: float = WS_DRAIN_TIMEOUT_SECONDS,
        ws_close_timeout: float = WS_CLOSE_TIMEOUT_SECONDS,
        allow_native_attach: bool = True,
        cockpit_split_pane: bool = True,
        base_path: str = "",
        label_prefix: str = "nexus.workspace",
        stream_name: str = "workbench",
        connect_url: str = "",
        desktop_enabled: bool = False,
        desktop_path: str = "/desktop/",
        desktop_static_dir: Path | None = None,
        desktop_storage_mode: str = "ephemeral",
        desktop_routing_judge: str = "table-only",
        desktop_codex_mode: str = "pod",
        desktop_data_class: str = "",
        desktop_hosted_model_clearance: str | None = None,
        desktop_data_classes: tuple[str, ...] = ("public", "normal", "confidential"),
        desktop_work_volume_mode: str = "ephemeral",
        spiffe_trust_domain: str = "",
        allowed_git_host: str = "",
        delegated_actor_key: bytes | None = None,
        delegated_actor_signer: DelegatedActorSigner | None = None,
        tab_gateway_token_key: bytes | None = None,
        tab_gateway_forwarder_url: str | None = None,
        enable_pod_control_push: bool = True,
    ) -> None:
        validate_dev_login_bind(host, authenticator.dev_login)
        if not (1 <= max_sessions_per_user <= 8):
            raise ValueError("max_sessions_per_user must be in 1..8")
        if not (1 <= max_total_sessions <= 64) or max_total_sessions < max_sessions_per_user:
            raise ValueError("max_total_sessions must be in max_sessions_per_user..64")
        if not (5 <= idle_timeout_minutes <= 1440):
            raise ValueError("idle_timeout_minutes must be in 5..1440")
        if not (1 <= max_ws_lifetime_seconds <= MAX_WS_LIFETIME_SECONDS_LIMIT):
            raise ValueError(f"max_ws_lifetime_seconds must be in 1..{MAX_WS_LIFETIME_SECONDS_LIMIT}")
        if desktop_storage_mode not in ALLOWED_DESKTOP_STORAGE_MODES:
            raise ValueError(f"invalid desktop_storage_mode {desktop_storage_mode!r}")
        if desktop_routing_judge not in ALLOWED_DESKTOP_ROUTING_JUDGES:
            raise ValueError(f"invalid desktop_routing_judge {desktop_routing_judge!r}")
        if desktop_codex_mode not in ALLOWED_DESKTOP_CODEX_MODES:
            raise ValueError(f"invalid desktop_codex_mode {desktop_codex_mode!r}")
        if desktop_work_volume_mode not in ALLOWED_DESKTOP_WORK_VOLUME_MODES:
            raise ValueError(f"invalid desktop_work_volume_mode {desktop_work_volume_mode!r}")
        if desktop_work_volume_mode == "persistent-per-user" and max_sessions_per_user > 1:
            raise ValueError(
                "desktop_work_volume_mode='persistent-per-user' requires max_sessions_per_user == 1 (RWO single-attach)"
            )

        self.host = host
        self.port = port
        self.backend = backend
        self.auth = authenticator
        self.max_sessions_per_user = max_sessions_per_user
        self.max_total_sessions = max_total_sessions
        self.idle_timeout_minutes = idle_timeout_minutes
        self.max_ws_lifetime_seconds = max_ws_lifetime_seconds
        self.ws_drain_timeout = ws_drain_timeout
        self.ws_close_timeout = ws_close_timeout
        self.allow_native_attach = allow_native_attach
        self.cockpit_split_pane = cockpit_split_pane
        self.base_path = base_path.rstrip("/") if base_path and base_path != "/" else ""
        self.label_prefix = label_prefix
        self.stream_name = stream_name
        self.connect_url = _validate_connect_url(connect_url, allow_loopback_http=authenticator.dev_login)
        self.desktop_enabled = bool(desktop_enabled)
        norm_desktop = (desktop_path or "/desktop").strip().rstrip("/")
        if not norm_desktop or not norm_desktop.startswith("/") or norm_desktop == "/":
            raise ValueError(f"desktop_path must be a non-root path starting with '/', got {desktop_path!r}")
        if norm_desktop == "/oauth2" or norm_desktop.startswith("/oauth2/"):
            raise ValueError(f"desktop_path must not be under /oauth2/, got {desktop_path!r}")
        if self.desktop_enabled and self.base_path and norm_desktop == self.base_path:
            raise ValueError(f"desktop_path {norm_desktop!r} must be distinct from terminal base_path {self.base_path!r}")
        self.desktop_path = norm_desktop
        self.desktop_static_dir = (
            Path(desktop_static_dir).resolve() if desktop_static_dir is not None else DEFAULT_DESKTOP_STATIC_DIR.resolve()
        )
        self.desktop_storage_mode = desktop_storage_mode
        self.desktop_routing_judge = desktop_routing_judge
        self.desktop_codex_mode = desktop_codex_mode
        self.desktop_work_volume_mode = desktop_work_volume_mode
        self.spiffe_trust_domain = spiffe_trust_domain.strip()
        self.allowed_git_host = allowed_git_host.strip()
        self._enable_pod_control_push = bool(enable_pod_control_push)
        self._tab_gateway_forwarder_url: str | None = None
        if not _DESKTOP_AVAILABLE:
            if self.desktop_enabled:
                raise RuntimeError("desktop runtime modules are required when desktop_enabled is true")
            if self.desktop_work_volume_mode == "persistent-per-user":
                raise RuntimeError(
                    "desktop pvc_manager module is required when desktop_work_volume_mode is 'persistent-per-user'"
                )
            if self.allowed_git_host:
                raise RuntimeError("desktop git_credential module is required when allowed_git_host is configured")
            if tab_gateway_forwarder_url is not None and tab_gateway_forwarder_url.strip():
                raise RuntimeError(
                    "desktop gateway_bridge module is required when tab_gateway_forwarder_url is configured"
                )
            if delegated_actor_signer is not None:
                raise RuntimeError(
                    "desktop delegated_actor module is required when delegated_actor_signer is provided"
                )
            if desktop_storage_mode != "ephemeral":
                raise RuntimeError(
                    "desktop storage_guard module is required when desktop_storage_mode is non-ephemeral"
                )
            if desktop_codex_mode != "pod":
                raise RuntimeError("desktop runtime modules are required when desktop_codex_mode is not 'pod'")
            self._desktop_storage_policy: DesktopStoragePolicy | None = None
            self._route_tier: str = "self-hosted"
            self._allowed_gateway_paths: frozenset[str] = frozenset()
            self._sessions: dict[str, ManagedSession] = {}
            self._wisp_manager: WispMuxManager | None = None
            self._actor_signer: DelegatedActorSigner | None = None
            self._tab_token_mgr: TabGatewayTokenManager | None = None
            self._git_push_grants: GitPushGrantManager | None = None
        else:
            if tab_gateway_forwarder_url is not None and tab_gateway_forwarder_url.strip():
                parsed_fwd = urlsplit(tab_gateway_forwarder_url.strip())
                if parsed_fwd.scheme != "http" or not parsed_fwd.hostname or not parsed_fwd.port:
                    raise ValueError(f"invalid tab_gateway_forwarder_url {tab_gateway_forwarder_url!r}")
                if not is_strict_loopback_ip(parsed_fwd.hostname):
                    raise ValueError("tab_gateway_forwarder_url must target a strict loopback IP")
                self._tab_gateway_forwarder_url = tab_gateway_forwarder_url.strip().rstrip("/")

            # R1-M4: Fail-closed confidential RAM-only browser storage guard (never fail-open to "normal").
            raw_dc = desktop_data_class.strip() if isinstance(desktop_data_class, str) else ""
            if not raw_dc:
                if desktop_storage_mode == "browser-cache":
                    raise StoragePolicyError(
                        400,
                        "explicit_data_class_required",
                        "explicit desktop_data_class is required when storageMode is 'browser-cache'",
                    )
                if not desktop_data_classes:
                    raise StoragePolicyError(400, "invalid_data_classes", "desktop_data_classes must be non-empty")
                raw_dc = str(desktop_data_classes[-1]).strip()
            norm_clearance = (
                desktop_hosted_model_clearance.strip()
                if isinstance(desktop_hosted_model_clearance, str) and desktop_hosted_model_clearance.strip()
                else None
            )
            self._desktop_storage_policy = enforce_desktop_storage_policy(
                stream_data_class=raw_dc,
                hosted_model_clearance=norm_clearance,
                data_classes=desktop_data_classes,
                storage_mode=desktop_storage_mode,
            )
            self._route_tier = (
                "self-hosted" if self._desktop_storage_policy.is_elevated_data_class else "hosted"
            )
            self._allowed_gateway_paths = allowed_paths_for_route_tier(self._route_tier)

            self._sessions = {}
            self._wisp_manager = WispMuxManager(
                allowed_destinations=TAB_ALLOWED_DESTINATIONS if desktop_codex_mode == "tab" else None
            )
            self._actor_signer = (
                delegated_actor_signer
                if delegated_actor_signer is not None
                else DelegatedActorSigner(
                    algorithm="HS256",
                    hmac_key=delegated_actor_key if delegated_actor_key is not None else secrets.token_bytes(32),
                )
            )
            self._tab_token_mgr = None
            if re.fullmatch(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$", self.stream_name):
                self._tab_token_mgr = TabGatewayTokenManager(
                    signing_key=tab_gateway_token_key if tab_gateway_token_key is not None else secrets.token_bytes(32),
                    stream=self.stream_name,
                )
            self._git_push_grants = (
                GitPushGrantManager(
                    allowed_git_host=self.allowed_git_host,
                    active_session_checker=self._is_active_session_owner,
                )
                if self.allowed_git_host
                else None
            )
        self._pending_claims_by_owner: dict[str, int] = {}
        self._pending_claims_total: int = 0
        self._wiping_owners: set[str] = set()
        self._lock = asyncio.Lock()
        self._server: asyncio.AbstractServer | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self.bound_port: int = port

    def _is_active_session_owner(self, session_id: str, owner_sub_hash: str) -> bool:
        sess = self._sessions.get(session_id)
        return sess is not None and sess.owner_sub_hash == owner_sub_hash

    async def start(self) -> None:
        await self.backend.start()
        self._server = await asyncio.start_server(self._handle_connection, self.host, self.port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])
        self._reaper_task = asyncio.create_task(self._idle_reaper_loop())

    async def shutdown(self) -> None:
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            try:
                await self._reaper_task
            except BaseException:
                pass
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        async with self._lock:
            all_sessions = list(self._sessions.values())
            self._sessions.clear()
        # H4: Parallelize session teardown with bounded timeout inside terminationGracePeriodSeconds.
        if self._wisp_manager is not None:
            try:
                await asyncio.wait_for(self._wisp_manager.shutdown(), timeout=5.0)
            except Exception:  # noqa: BLE001
                pass
        if all_sessions:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*(self._teardown_session(s) for s in all_sessions), return_exceptions=True),
                    timeout=15.0,
                )
            except asyncio.TimeoutError:
                pass
        await self.backend.shutdown()

    async def _idle_reaper_loop(self) -> None:
        timeout_sec = float(self.idle_timeout_minutes * 60)
        while True:
            await asyncio.sleep(30.0)
            try:
                now = time.time()
                stale: list[ManagedSession] = []
                async with self._lock:
                    for sid, sess in list(self._sessions.items()):
                        has_wisp = (
                            self._wisp_manager is not None and self._wisp_manager.has_active_for_session(sid)
                        ) or sess.pending_wisp_connects > 0
                        if not sess.clients and not has_wisp and (now - sess.last_activity_at) > timeout_sec:
                            stale.append(self._sessions.pop(sid))
                for sess in stale:
                    try:
                        async with sess.op_lock:
                            await self._teardown_session(sess)
                    except Exception:  # noqa: BLE001
                        # M3: Never let one transient backend error kill the idle reaper loop.
                        pass
                # R2-H1 + R3-M1: Snapshot active_slot_ids and snapshot_at atomically under self._lock
                # so reconcile() waiting on backend locks can never reap a pod claimed after snapshot_at.
                async with self._lock:
                    active_slot_ids = {s.slot.slot_id for s in self._sessions.values()}
                    snapshot_at = time.time()
                try:
                    await self.backend.reconcile(active_slot_ids, snapshot_at=snapshot_at)
                except Exception:  # noqa: BLE001
                    pass
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass

    def _write_local_gitconfig(self, home_dir: Path) -> None:
        if not self.allowed_git_host:
            return
        gitconfig = home_dir / ".gitconfig"
        if not gitconfig.is_symlink():
            content = build_git_credential_config(allowed_git_host=self.allowed_git_host)
            fd = os.open(gitconfig, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                handle = os.fdopen(fd, "w", encoding="utf-8")
            except Exception:
                os.close(fd)
                raise
            with handle:
                handle.write(content)
            os.chmod(gitconfig, 0o600)

    def _ensure_actor_refresh_task(self, sess: ManagedSession, *, initial_delay: float = 240.0) -> None:
        if (
            not isinstance(self.backend, KubernetesWarmPoolBackend)
            or not self._enable_pod_control_push
            or self._actor_signer is None
            or not self.spiffe_trust_domain
            or not self.backend.has_gateway_control_endpoint(sess.slot)
        ):
            return
        if sess.actor_refresh_task is not None and not sess.actor_refresh_task.done():
            sess.actor_refresh_task.cancel()
        sess.actor_refresh_task = asyncio.create_task(
            self._delegated_actor_refresh_loop(sess, initial_delay=initial_delay)
        )

    async def _push_session_runtime_to_pod(self, sess: ManagedSession) -> None:
        """Pushes broker-signed `X-Nexus-Delegated-Actor` (`human: false`) to `gateway-bridge` and
        verified `GIT_AUTHOR_*` unidirectionally to `session-agent` (decoupled with short retry backoff, R2-H4).
        """
        if isinstance(self.backend, KubernetesWarmPoolBackend):
            if not self._enable_pod_control_push:
                return
            if (
                self._actor_signer is not None
                and self.spiffe_trust_domain
                and self.backend.has_gateway_control_endpoint(sess.slot)
            ):
                initial_ok = False
                try:
                    assertion = self._actor_signer.mint(
                        stream=self.stream_name,
                        sub_hash=sess.owner_sub_hash,
                        session_id=sess.session_id,
                        trust_domain=self.spiffe_trust_domain,
                    )
                    exp_ts = extract_unverified_exp(assertion) or int(time.time() + 300)
                    await self.backend.push_delegated_actor(sess.slot, assertion, exp_ts)
                    initial_ok = True
                except Exception:  # noqa: BLE001
                    initial_ok = False
                # R2-H4: Always start refresh loop (retrying every 5s if initial push failed!).
                self._ensure_actor_refresh_task(sess, initial_delay=240.0 if initial_ok else 5.0)
            if sess.git_identity or self.allowed_git_host:
                try:
                    await self.backend.push_session_context(
                        sess.slot,
                        git_identity=sess.git_identity,
                    )
                except Exception:  # noqa: BLE001
                    pass
            return

        # Local backend: ensure host-pinned .gitconfig is present in slot home_dir.
        if self._git_push_grants is not None and self.allowed_git_host and sess.git_cred_server is not None:
            self._write_local_gitconfig(sess.slot.home_dir)

    def _local_session_extra_env(self, sess: ManagedSession) -> dict[str, str] | None:
        env: dict[str, str] = {}
        if sess.git_identity:
            env.update(sess.git_identity)
        if sess.git_cred_server is not None and sess.git_loopback_secret:
            env["NEXUS_GIT_CREDENTIAL_URL"] = sess.git_cred_server.endpoint_url
            env["NEXUS_GIT_CREDENTIAL_TOKEN"] = sess.git_loopback_secret
            env["NEXUS_SESSION_ID"] = sess.session_id
            env["NEXUS_OWNER_SUB_HASH"] = sess.owner_sub_hash
        return env or None

    async def _delegated_actor_refresh_loop(
        self,
        sess: ManagedSession,
        *,
        initial_delay: float = 240.0,
    ) -> None:
        """Refreshes the pod sidecar's `X-Nexus-Delegated-Actor` every 240s (or every 5s on error, R2-H4)."""
        next_delay = max(1.0, float(initial_delay))
        try:
            while not sess.closed:
                await asyncio.sleep(next_delay)
                if sess.closed:
                    return
                if not isinstance(self.backend, KubernetesWarmPoolBackend):
                    return
                if self._actor_signer is None or not self.backend.has_gateway_control_endpoint(sess.slot):
                    return
                try:
                    assertion = self._actor_signer.mint(
                        stream=self.stream_name,
                        sub_hash=sess.owner_sub_hash,
                        session_id=sess.session_id,
                        trust_domain=self.spiffe_trust_domain,
                    )
                    exp_ts = extract_unverified_exp(assertion) or int(time.time() + 300)
                    await self.backend.push_delegated_actor(sess.slot, assertion, exp_ts)
                    next_delay = 240.0
                except Exception:  # noqa: BLE001
                    next_delay = 5.0
        except asyncio.CancelledError:
            return

    async def _teardown_session(self, sess: ManagedSession, *, raise_on_destroy_error: bool = False) -> None:
        sess.closed = True
        if sess.actor_refresh_task is not None and not sess.actor_refresh_task.done():
            sess.actor_refresh_task.cancel()
            try:
                await sess.actor_refresh_task
            except BaseException:
                pass
            sess.actor_refresh_task = None
        if sess.git_cred_server is not None:
            try:
                await sess.git_cred_server.shutdown()
            except Exception:  # noqa: BLE001
                pass
            sess.git_cred_server = None
        clients = list(sess.clients.values())
        sess.clients.clear()
        if self._tab_token_mgr is not None:
            self._tab_token_mgr.revoke_session(sess.session_id)
        if self._git_push_grants is not None:
            self._git_push_grants.revoke_session(sess.session_id)
        if self._wisp_manager is not None:
            try:
                await asyncio.wait_for(self._wisp_manager.close_for_session(sess.session_id), timeout=3.0)
            except Exception:  # noqa: BLE001
                pass

        async def _close_one(client: ConnectedClient) -> None:
            client.resetting = True
            try:
                await asyncio.wait_for(
                    client.ws.send_text(json.dumps({"type": "session_closed", "session_id": sess.session_id})),
                    timeout=self.ws_close_timeout,
                )
            except Exception:  # noqa: BLE001
                pass
            if client.attachment is not None:
                try:
                    await asyncio.wait_for(client.attachment.detach(), timeout=3.0)
                except Exception:  # noqa: BLE001
                    pass
                client.attachment = None
            try:
                await client.ws.close(1000, "session closed")
            except Exception:  # noqa: BLE001
                pass

        try:
            if clients:
                await asyncio.gather(*(_close_one(c) for c in clients), return_exceptions=True)
        finally:
            try:
                await self.backend.destroy_slot(sess.slot)
            except Exception:  # noqa: BLE001
                if raise_on_destroy_error:
                    raise

    def _strip_base_path(self, raw_path: str) -> str:
        path = raw_path.split("?", 1)[0]
        if self.base_path and (path == self.base_path or path.startswith(self.base_path + "/")):
            stripped = path[len(self.base_path) :]
            return stripped if stripped else "/"
        return path

    def _allowed_dev_hosts(self) -> frozenset[str]:
        hosts = {
            f"127.0.0.1:{self.bound_port}",
            f"[::1]:{self.bound_port}",
            f"localhost:{self.bound_port}",
        }
        if self.bound_port == 80:
            hosts.update({"127.0.0.1", "[::1]", "localhost"})
        return frozenset(hosts)

    def _validate_dev_loopback_host(self, headers: dict[str, str]) -> None:
        """Blocks DNS-rebinding attacks against loopback `--dev-login` broker (H5)."""
        if not self.auth.dev_login:
            return
        host_hdr = next((v.strip().lower() for k, v in headers.items() if k.lower() == "host"), "")
        if host_hdr not in self._allowed_dev_hosts():
            raise AuthError(403, f"non-loopback Host header {host_hdr!r} refused in --dev-login mode")

    def _security_headers(self) -> list[str]:
        return [
            f"Content-Security-Policy: {STRICT_CSP}",
            "X-Frame-Options: DENY",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            "Cache-Control: no-store",
            "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        ]

    def _desktop_security_headers(
        self,
        *,
        clear_storage_boot: bool = False,
        static_frame: bool = False,
    ) -> list[str]:
        pol = self._desktop_storage_policy
        if pol is None:
            raise RuntimeError("desktop storage policy unavailable in standalone terminal-workbench")
        csp = DESKTOP_STATIC_CSP if static_frame else DESKTOP_CSP
        frame_opt = "SAMEORIGIN" if static_frame else "DENY"
        hdrs = [
            "Cross-Origin-Opener-Policy: same-origin",
            "Cross-Origin-Embedder-Policy: require-corp",
            "Cross-Origin-Resource-Policy: same-origin",
            f"Content-Security-Policy: {csp}",
            f"X-Frame-Options: {frame_opt}",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            (
                "Cache-Control: no-store, no-cache, must-revalidate, private"
                if pol.ram_only
                else "Cache-Control: private, no-cache"
            ),
            "Permissions-Policy: camera=(), microphone=(), geolocation=()",
            f"X-Nexus-Desktop-Storage-Mode: {pol.effective_mode}",
            f"X-Nexus-Desktop-Ram-Only: {'true' if pol.ram_only else 'false'}",
        ]
        if pol.ram_only:
            hdrs.append("Pragma: no-cache")
            if clear_storage_boot:
                hdrs.append('Clear-Site-Data: "storage", "cache"')
        return hdrs

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: list[str] | None = None,
        desktop_headers: bool = False,
        clear_storage_boot: bool = False,
        static_frame: bool = False,
    ) -> None:
        sec_hdrs = (
            self._desktop_security_headers(
                clear_storage_boot=clear_storage_boot,
                static_frame=static_frame,
            )
            if desktop_headers
            else self._security_headers()
        )
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            *sec_hdrs,
            "Connection: close",
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    async def _send_desktop_static_file(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        target: Path,
        headers: dict[str, str],
    ) -> None:
        """Streams a same-origin `/desktop/static/*` asset with RFC 9110 Range, ETag, and HEAD support."""
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, open_flags)
        except OSError:
            if method == "HEAD":
                await self._send_response(
                    writer,
                    404,
                    "Not Found",
                    b"",
                    content_type="application/json; charset=utf-8",
                    desktop_headers=True,
                    static_frame=True,
                )
            else:
                await self._send_json(
                    writer,
                    404,
                    {"error": "static asset not found"},
                    desktop_headers=True,
                    static_frame=True,
                )
            return

        try:
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode):
                    if method == "HEAD":
                        await self._send_response(
                            writer,
                            404,
                            "Not Found",
                            b"",
                            content_type="application/json; charset=utf-8",
                            desktop_headers=True,
                            static_frame=True,
                        )
                    else:
                        await self._send_json(
                            writer,
                            404,
                            {"error": "static asset not found"},
                            desktop_headers=True,
                            static_frame=True,
                        )
                    return

                total_size = st.st_size
                etag = f'"{total_size:x}-{st.st_mtime_ns:x}"'
                ctype = DESKTOP_STATIC_MIME.get(target.suffix.lower(), "application/octet-stream")
                sec_hdrs = self._desktop_security_headers(static_frame=True)
                lower = {k.lower(): v for k, v in headers.items()}

                inm = lower.get("if-none-match", "")
                if inm and _etag_matches_if_none_match(inm, etag):
                    hdrs = [
                        "HTTP/1.1 304 Not Modified",
                        f"ETag: {etag}",
                        "Accept-Ranges: bytes",
                        *sec_hdrs,
                        "Connection: close",
                    ]
                    writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
                    await writer.drain()
                    return

                range_hdr = lower.get("range", "") if method == "GET" else ""
                if_range = lower.get("if-range", "").strip()
                if range_hdr and if_range and if_range != etag:
                    # RFC 9110 §13.1.5: mismatched If-Range falls back to a full 200 OK representation.
                    range_hdr = ""

                start = 0
                end = total_size - 1
                status = 200
                reason = "OK"
                extra_hdrs = [
                    f"ETag: {etag}",
                    "Accept-Ranges: bytes",
                ]

                if range_hdr:
                    parsed = _parse_single_byte_range(range_hdr, total_size)
                    if parsed == "unsatisfiable":
                        hdrs = [
                            "HTTP/1.1 416 Range Not Satisfiable",
                            f"Content-Range: bytes */{total_size}",
                            f"ETag: {etag}",
                            "Accept-Ranges: bytes",
                            "Content-Length: 0",
                            *sec_hdrs,
                            "Connection: close",
                        ]
                        writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
                        await writer.drain()
                        return
                    if isinstance(parsed, tuple):
                        start, end = parsed
                        status = 206
                        reason = "Partial Content"
                        extra_hdrs.append(f"Content-Range: bytes {start}-{end}/{total_size}")

                content_length = (end - start + 1) if total_size > 0 else 0
                hdrs = [
                    f"HTTP/1.1 {status} {reason}",
                    f"Content-Type: {ctype}",
                    f"Content-Length: {content_length}",
                    *extra_hdrs,
                    *sec_hdrs,
                    "Connection: close",
                ]
                writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
                await writer.drain()

                if method == "HEAD" or content_length == 0:
                    return

                remaining = content_length
                if start > 0:
                    fh.seek(start)
                while remaining > 0:
                    chunk = fh.read(min(DESKTOP_STATIC_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
                    remaining -= len(chunk)
        except (ConnectionError, OSError):
            return

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, object],
        *,
        extra_headers: list[str] | None = None,
        desktop_headers: bool = False,
        static_frame: bool = False,
    ) -> None:
        reason = {
            200: "OK",
            201: "Created",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            409: "Conflict",
            413: "Payload Too Large",
            429: "Too Many Requests",
            500: "Internal Server Error",
            503: "Service Unavailable",
        }.get(status, "OK")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        await self._send_response(
            writer,
            status,
            reason,
            body,
            extra_headers=extra_headers,
            desktop_headers=desktop_headers,
            static_frame=static_frame,
        )

    async def _send_redirect(
        self,
        writer: asyncio.StreamWriter,
        location: str,
        *,
        extra_headers: list[str] | None = None,
        desktop_headers: bool = False,
    ) -> None:
        hdrs = [f"Location: {location}"]
        if extra_headers:
            hdrs.extend(extra_headers)
        await self._send_response(
            writer,
            302,
            "Found",
            b"",
            content_type="text/plain; charset=utf-8",
            extra_headers=hdrs,
            desktop_headers=desktop_headers,
        )

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, dict[str, str], bytes] | None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            return None
        lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) < 2:
            raise _BadRequestError(400, "malformed HTTP request line")
        method = parts[0].upper()
        raw_target = parts[1]
        headers: dict[str, str] = {}
        seen_lower: set[str] = set()
        for line in lines[1:]:
            if ":" not in line:
                raise _BadRequestError(400, "malformed HTTP header")
            k, v = line.split(":", 1)
            ks = k.strip()
            kl = ks.lower()
            if kl == "transfer-encoding":
                raise _BadRequestError(400, "Transfer-Encoding is not permitted")
            if kl in SINGLETON_HEADERS and kl in seen_lower:
                raise _BadRequestError(400, f"duplicate header {kl!r} refused")
            seen_lower.add(kl)
            headers[ks] = v.strip()

        content_length = 0
        for k, v in headers.items():
            if k.lower() == "content-length":
                if not (v.isascii() and v.isdigit()):
                    raise _BadRequestError(400, "invalid Content-Length")
                content_length = int(v)
        if content_length < 0 or content_length > MAX_HTTP_BODY_BYTES:
            raise _BadRequestError(413, "HTTP request body exceeds limit")
        body = b""
        if content_length > 0:
            try:
                body = await asyncio.wait_for(reader.readexactly(content_length), timeout=10.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                return None
        return method, raw_target, headers, body

    def _get_owned_session_or_none(self, session_id: str, owner_sub_hash: str) -> ManagedSession | None:
        if not SESSION_ID_RE.fullmatch(session_id):
            return None
        sess = self._sessions.get(session_id)
        if sess is None or sess.owner_sub_hash != owner_sub_hash:
            return None
        return sess

    async def _broadcast_clients(self, sess: ManagedSession) -> None:
        payload = json.dumps(
            {
                "type": "clients",
                "session_id": sess.session_id,
                "count": len(sess.clients),
                "clients": [
                    {"client_id": c.client_id, "kind": c.kind, "cols": c.cols, "rows": c.rows}
                    for c in sess.clients.values()
                ],
            }
        )
        for client in list(sess.clients.values()):
            try:
                await client.ws.send_text(payload)
            except Exception:  # noqa: BLE001
                pass

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        keep_open = False
        try:
            try:
                req = await self._read_http_request(reader)
            except _BadRequestError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message})
                return
            if req is None:
                return
            method, raw_target, headers, body = req
            path = self._strip_base_path(raw_target)

            # 1. Health endpoints (unauthenticated minimal status; zero user data).
            if method == "GET" and path == "/healthz":
                telem = self.backend.pool_telemetry()
                await self._send_json(
                    writer,
                    200,
                    {
                        "status": "ok",
                        "backend": telem.get("backend"),
                        "warm_ready": telem.get("warm_ready"),
                        "warm_pool_size": telem.get("warm_pool_size"),
                    },
                )
                return

            if method == "GET" and path == "/readyz":
                ready = await self.backend.check_ready()
                telem = self.backend.pool_telemetry()
                await self._send_json(
                    writer,
                    200 if ready else 503,
                    {
                        "status": "ok" if ready else "unavailable",
                        "backend": telem.get("backend"),
                        "warm_ready": telem.get("warm_ready"),
                        "warm_pool_size": telem.get("warm_pool_size"),
                    },
                )
                return

            # H5: Block DNS-rebinding Host headers on loopback `--dev-login` mode before routing.
            try:
                self._validate_dev_loopback_host(headers)
            except AuthError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message})
                return

            # 1. Opt-in Hybrid Desktop routes under `<desktop.path>*` (strict COOP/COEP + Desktop CSP + locked Wisp mux).
            raw_path, _, raw_query = raw_target.partition("?")
            if self.desktop_enabled and (
                raw_path == self.desktop_path or raw_path.startswith(self.desktop_path + "/")
            ):
                keep_open = await self._handle_desktop_request(
                    reader, writer, method, raw_path, raw_query, headers, body
                )
                return

            # 2. Static UI assets (strict hardcoded allowlist, zero CDN, zero path traversal).
            if method == "GET" and path in STATIC_ASSETS:
                filename, ctype = STATIC_ASSETS[path]
                asset_path = UI_DIR / filename
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    asset_path.read_bytes(),
                    content_type=ctype,
                )
                return

            # 3. Local dev SSO endpoints (strictly disabled / 404 in cluster mode).
            if path == "/login":
                if not self.auth.dev_login:
                    await self._send_json(writer, 404, {"error": "not found"})
                    return
                if method == "GET":
                    await self._send_response(
                        writer,
                        200,
                        "OK",
                        _render_dev_login_html(self.base_path),
                        content_type="text/html; charset=utf-8",
                    )
                    return
                if method == "POST":
                    try:
                        validate_same_origin(headers, require_origin_or_xhr=True)
                    except AuthError as exc:
                        await self._send_json(writer, exc.status, {"error": exc.message})
                        return
                    ctype = next((v.lower() for k, v in headers.items() if k.lower() == "content-type"), "")
                    persona_id = ""
                    is_json = "application/json" in ctype
                    if is_json:
                        try:
                            data = json.loads(body.decode("utf-8")) if body else {}
                            persona_id = str(data.get("persona", "")) if isinstance(data, dict) else ""
                        except Exception:  # noqa: BLE001
                            persona_id = ""
                    else:
                        form = parse_qs(body.decode("utf-8", errors="replace"))
                        persona_id = (form.get("persona") or [""])[0]
                    try:
                        cookie_val, ident = self.auth.issue_dev_cookie_value(persona_id)
                    except AuthError as exc:
                        if is_json:
                            await self._send_json(writer, exc.status, {"error": exc.message})
                        else:
                            await self._send_response(
                                writer,
                                exc.status,
                                "Bad Request",
                                _render_dev_login_html(self.base_path, exc.message),
                                content_type="text/html; charset=utf-8",
                            )
                        return
                    set_cookie = self.auth.format_set_cookie(cookie_val)
                    if is_json:
                        await self._send_json(
                            writer,
                            200,
                            {"ok": True, "identity": ident.to_public_dict()},
                            extra_headers=[f"Set-Cookie: {set_cookie}"],
                        )
                    else:
                        await self._send_redirect(
                            writer,
                            f"{self.base_path}/" if self.base_path else "/",
                            extra_headers=[f"Set-Cookie: {set_cookie}"],
                        )
                    return

            if path == "/logout":
                if not self.auth.dev_login:
                    await self._send_json(writer, 404, {"error": "not found"})
                    return
                if method in ("GET", "POST"):
                    if method == "POST":
                        try:
                            validate_same_origin(headers, require_origin_or_xhr=True)
                        except AuthError as exc:
                            await self._send_json(writer, exc.status, {"error": exc.message})
                            return
                    clear_cookie = self.auth.format_clear_cookie()
                    await self._send_redirect(
                        writer,
                        f"{self.base_path}/login",
                        extra_headers=[f"Set-Cookie: {clear_cookie}"],
                    )
                    return

            # 4a. Browser WebSocket PTY endpoint: `/ws/sessions/<session_id>` (apps-login / dev-cookie ONLY — M1).
            if method == "GET" and path.startswith("/ws/sessions/"):
                session_id = path[len("/ws/sessions/") :]
                keep_open = await self._handle_ws_upgrade(reader, writer, headers, session_id, attach_only=False)
                return

            # 4b. Native CLI attach WebSocket endpoint: `/ws/attach/<session_id>` (single-use HMAC token ONLY — M1).
            if method == "GET" and path.startswith("/ws/attach/"):
                session_id = path[len("/ws/attach/") :]
                keep_open = await self._handle_ws_upgrade(reader, writer, headers, session_id, attach_only=True)
                return

            # 5. Authenticated UI root `/`
            if method == "GET" and path in ("/", ""):
                try:
                    self.auth.authenticate_http(headers)
                except AuthError as exc:
                    if self.auth.dev_login and exc.status == 401:
                        await self._send_redirect(writer, f"{self.base_path}/login")
                        return
                    await self._send_json(writer, exc.status, {"error": exc.message})
                    return
                index_html = (UI_DIR / "index.html").read_text(encoding="utf-8")
                desktop_href = f"{self.desktop_path}/" if self.desktop_enabled else ""
                replacements = {
                    "__BASE_PATH__": html.escape(self.base_path, quote=True),
                    "__STREAM_NAME__": html.escape(self.stream_name, quote=True),
                    "__FACTORY_NAME__": html.escape(self.auth.factory_name or "", quote=True),
                    "__CONNECT_URL__": html.escape(self.connect_url, quote=True),
                    "__DESKTOP_HREF__": html.escape(desktop_href, quote=True),
                }
                rendered = index_html
                for tok, val in replacements.items():
                    rendered = rendered.replace(tok, val)
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    rendered.encode("utf-8"),
                    content_type="text/html; charset=utf-8",
                )
                return

            # 6. Authenticated REST API endpoints
            try:
                identity = self.auth.authenticate_http(headers)
            except AuthError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message})
                return

            # H5: Enforce same-origin / X-Requested-With on ALL state-changing REST calls (cluster + dev).
            if method in ("POST", "DELETE", "PUT", "PATCH"):
                try:
                    validate_same_origin(headers, require_origin_or_xhr=True)
                except AuthError as exc:
                    await self._send_json(writer, exc.status, {"error": exc.message})
                    return

            await self._handle_api(writer, method, path, headers, body, identity)
        finally:
            if not keep_open:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass

    async def _handle_api(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        identity: VerifiedIdentity,
        *,
        desktop_headers: bool = False,
    ) -> None:
        async def _reply(status: int, payload: dict[str, object]) -> None:
            await self._send_json(writer, status, payload, desktop_headers=desktop_headers)

        if method == "GET" and path == "/api/me":
            caps: dict[str, object] = {
                "allow_native_attach": self.allow_native_attach,
                "cockpit_split_pane": self.cockpit_split_pane,
            }
            if self.desktop_enabled:
                caps["desktop_enabled"] = True
                caps["desktop_path"] = f"{self.desktop_path}/"
                caps["desktop_codex_mode"] = self.desktop_codex_mode
                caps["desktop_storage_mode"] = self._desktop_storage_policy.effective_mode
                caps["desktop_ram_only"] = self._desktop_storage_policy.ram_only
                caps["desktop_work_volume_mode"] = self.desktop_work_volume_mode
            await _reply(
                200,
                {
                    **identity.to_public_dict(),
                    "auth_mode": "dev-login" if self.auth.dev_login else "apps-login",
                    "stream_name": self.stream_name,
                    "factory_name": self.auth.factory_name or None,
                    "connect_url": self.connect_url or None,
                    "backend": self.backend.backend_name,
                    "base_path": self.base_path,
                    "capabilities": caps,
                    "limits": {
                        "max_sessions_per_user": self.max_sessions_per_user,
                        "max_total_sessions": self.max_total_sessions,
                        "idle_timeout_minutes": self.idle_timeout_minutes,
                        "max_ws_lifetime_seconds": self.max_ws_lifetime_seconds,
                    },
                },
            )
            return

        if method == "GET" and path == "/api/desktop/config":
            # L5: Serve strictly under `<desktop.path>api/desktop/config` so RAM-only desktop headers always apply.
            if not self.desktop_enabled or not desktop_headers:
                await _reply(404, {"error": "desktop config is served only under <desktop.path>api/desktop/config"})
                return
            cfg_payload: dict[str, object] = {
                **self._desktop_storage_policy.runtime_config_dict(),
                "codexMode": self.desktop_codex_mode,
                "routingJudge": self.desktop_routing_judge,
                "workVolumeMode": self.desktop_work_volume_mode,
                "allowedGitHost": self.allowed_git_host or None,
                "spiffeTrustDomain": self.spiffe_trust_domain or None,
            }
            if self.desktop_codex_mode == "tab":
                route_tier = "self-hosted" if self._desktop_storage_policy.is_elevated_data_class else "hosted"
                tab_cfgs = generate_agent_configs(codex_mode="tab", route_tier=route_tier)
                cfg_payload["agentConfigs"] = {
                    "configDirName": tab_cfgs.config_dir_name,
                    "configRelPath": tab_cfgs.config_rel_path,
                    "environmentsRelPath": tab_cfgs.environments_rel_path,
                    "configToml": tab_cfgs.config_toml,
                    "environmentsToml": tab_cfgs.environments_toml,
                    "baseUrl": tab_cfgs.base_url,
                }
            await _reply(200, cfg_payload)
            return

        if method == "POST" and path == "/api/work-volume/wipe":
            if not isinstance(self.backend, KubernetesWarmPoolBackend) or self.backend.pvc_manager is None:
                await _reply(404, {"error": "persistent per-user work volume is not enabled"})
                return
            try:
                req_data = json.loads(body.decode("utf-8")) if body else {}
            except Exception:  # noqa: BLE001
                await _reply(400, {"error": "invalid JSON body"})
                return
            if not isinstance(req_data, dict):
                await _reply(400, {"error": "JSON body must be an object"})
                return
            try:
                reject_client_owner_override(req_data)
            except AuthError as exc:
                await _reply(exc.status, {"error": exc.message})
                return
            confirm_phrase = str(req_data.get("confirm_phrase") or "")
            req_pvc: str | None = None
            if "pvc_name" in req_data:
                raw_pvc = req_data.get("pvc_name")
                if not isinstance(raw_pvc, str) or not raw_pvc.strip():
                    await _reply(400, {"error": "pvc_name must be a non-empty string when supplied"})
                    return
                req_pvc = raw_pvc.strip()

            # Verify ownership and confirmation BEFORE acquiring wipe lock or touching active pods.
            try:
                handle = await asyncio.to_thread(
                    self.backend.pvc_manager.get_user_work_pvc,
                    identity.owner_sub_hash,
                    requested_pvc_name=req_pvc,
                )
            except PvcNotFoundError as exc:
                await _reply(404, {"error": exc.message})
                return
            except PvcError as exc:
                await _reply(exc.status, {"error": exc.message})
                return

            if confirm_phrase.strip() != f"WIPE {handle.pvc_name}":
                await _reply(400, {"error": f"explicit confirmation phrase 'WIPE {handle.pvc_name}' required"})
                return

            # R1-M6: Serialize wipe per owner and block concurrent POST /api/sessions until PVC DELETE completes.
            async with self._lock:
                if identity.owner_sub_hash in self._wiping_owners:
                    await _reply(409, {"error": "work volume wipe already in progress"})
                    return
                if self._pending_claims_by_owner.get(identity.owner_sub_hash, 0) > 0:
                    await _reply(409, {"error": "session creation in progress; retry wipe shortly"})
                    return
                self._wiping_owners.add(identity.owner_sub_hash)
                owned_sessions = [
                    self._sessions.pop(sid)
                    for sid, s in list(self._sessions.items())
                    if s.owner_sub_hash == identity.owner_sub_hash
                ]

            try:
                for s in owned_sessions:
                    try:
                        async with s.op_lock:
                            await self._teardown_session(s, raise_on_destroy_error=True)
                    except Exception as exc:  # noqa: BLE001
                        await _reply(503, {"error": f"failed to detach active pod before wipe: {exc}"})
                        return

                # R2-M5: Always tear down any lingering owned persistent pod (including after a prior failed
                # wipe retry!) and wait for 404 before issuing PVC DELETE.
                try:
                    await self.backend.teardown_owner_persistent_pods(identity.owner_sub_hash)
                except Exception as exc:  # noqa: BLE001
                    await _reply(503, {"error": f"failed to detach lingering persistent pod before wipe: {exc}"})
                    return

                try:
                    res = await self.backend.wipe_user_work_pvc(
                        identity.owner_sub_hash,
                        confirm_phrase=confirm_phrase,
                        requested_pvc_name=req_pvc,
                    )
                except PvcNotFoundError as exc:
                    await _reply(404, {"error": exc.message})
                    return
                except PvcError as exc:
                    await _reply(exc.status, {"error": exc.message})
                    return
                await _reply(
                    200,
                    {
                        "action": res.action,
                        "pvc_name": res.pvc_name,
                        "pvc_deleted": res.pvc_deleted,
                        "pvc_preserved": res.pvc_preserved,
                    },
                )
            finally:
                async with self._lock:
                    self._wiping_owners.discard(identity.owner_sub_hash)
            return

        if method == "GET" and path == "/api/pool":
            telem = await self.backend.refresh_pool_telemetry()
            caller_count = sum(1 for s in self._sessions.values() if s.owner_sub_hash == identity.owner_sub_hash)
            await _reply(
                200,
                {
                    **telem,
                    "caller_active_sessions": caller_count,
                    "total_active_sessions": len(self._sessions),
                    "max_sessions_per_user": self.max_sessions_per_user,
                    "max_total_sessions": self.max_total_sessions,
                },
            )
            return

        if method == "GET" and path == "/api/sessions":
            owned = [
                s.to_public_dict(self.label_prefix)
                for s in self._sessions.values()
                if s.owner_sub_hash == identity.owner_sub_hash
            ]
            owned.sort(key=lambda item: float(item["created_at"]))  # type: ignore[arg-type]
            await _reply(200, {"sessions": owned})
            return

        if method == "POST" and path == "/api/sessions":
            req_data: dict[str, Any] = {}
            if body:
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    await _reply(400, {"error": "invalid JSON body"})
                    return
                if not isinstance(parsed, dict):
                    await _reply(400, {"error": "JSON body must be an object"})
                    return
                try:
                    reject_client_owner_override(parsed)
                except AuthError as exc:
                    await _reply(exc.status, {"error": exc.message})
                    return
                for bad_git_key in parsed:
                    if str(bad_git_key).lower() in FORBIDDEN_GIT_OVERRIDE_KEYS:
                        await _reply(400, {"error": f"client-supplied Git identity field `{bad_git_key}` is forbidden"})
                        return
                req_data = parsed

            # R1-M2 / L4: Only derive Git identity when allowed_git_host is configured, reject client overrides,
            # and fall back to users.noreply.<allowed_git_host> if X-Forwarded-Email is malformed/IDN (L4).
            git_identity_env: dict[str, str] | None = None
            if self.allowed_git_host:
                for hk in headers:
                    if str(hk).lower() in FORBIDDEN_GIT_OVERRIDE_KEYS:
                        await _reply(400, {"error": f"client-supplied Git identity header `{hk}` is forbidden"})
                        return
                fallback_dom = f"users.noreply.{self.allowed_git_host.split(':', 1)[0]}"
                if self.auth.dev_login:
                    git_identity_env = build_git_identity_env(identity, fallback_email_domain=fallback_dom)
                else:
                    try:
                        git_identity_env = build_git_identity_env(
                            identity,
                            verified_headers=headers,
                            fallback_email_domain=fallback_dom,
                        )
                    except GitIdentityError:
                        git_identity_env = build_git_identity_env(identity, fallback_email_domain=fallback_dom)

            raw_title = str(req_data.get("title", "")).strip()
            title = raw_title[:48] if raw_title else ""

            async with self._lock:
                if identity.owner_sub_hash in self._wiping_owners:
                    await _reply(409, {"error": "work volume wipe in progress; retry after wipe completes"})
                    return
                user_sessions = [s for s in self._sessions.values() if s.owner_sub_hash == identity.owner_sub_hash]
                pending_user = self._pending_claims_by_owner.get(identity.owner_sub_hash, 0)
                if len(user_sessions) + pending_user >= self.max_sessions_per_user:
                    await _reply(429, {"error": f"max sessions per user ({self.max_sessions_per_user}) reached"})
                    return
                if len(self._sessions) + self._pending_claims_total >= self.max_total_sessions:
                    await _reply(429, {"error": f"max total sessions ({self.max_total_sessions}) reached"})
                    return
                self._pending_claims_by_owner[identity.owner_sub_hash] = pending_user + 1
                self._pending_claims_total += 1
                session_id = f"tui-{secrets.token_hex(6)}"
                if not title:
                    title = f"TUI #{len(user_sessions) + pending_user + 1}"

            # R2-H4: On local backends, start per-session LoopbackGitCredentialServer BEFORE claim_slot
            # so initial PTY/tmux shells inherit per-slot GIT_* + NEXUS_GIT_CREDENTIAL_* directly!
            local_git_srv: LoopbackGitCredentialServer | None = None
            local_git_secret = ""
            local_extra_env: dict[str, str] = {}
            if not isinstance(self.backend, KubernetesWarmPoolBackend):
                if git_identity_env:
                    local_extra_env.update(git_identity_env)
                if self._git_push_grants is not None and self.allowed_git_host:
                    local_git_secret = secrets.token_hex(32)
                    local_git_srv = LoopbackGitCredentialServer(
                        grant_manager=self._git_push_grants,
                        channel_secret=local_git_secret,
                        expected_session_id=session_id,
                        expected_owner_sub_hash=identity.owner_sub_hash,
                        bind_host="127.0.0.1",
                        bind_port=0,
                    )
                    await local_git_srv.start()
                    local_extra_env["NEXUS_GIT_CREDENTIAL_URL"] = local_git_srv.endpoint_url
                    local_extra_env["NEXUS_GIT_CREDENTIAL_TOKEN"] = local_git_secret
                    local_extra_env["NEXUS_SESSION_ID"] = session_id
                    local_extra_env["NEXUS_OWNER_SUB_HASH"] = identity.owner_sub_hash

            try:
                if isinstance(self.backend, (LocalTmuxBackend, LocalPtyBackend)):
                    slot, warm_hit, latency_ms = await self.backend.claim_slot(
                        identity.owner_sub_hash,
                        session_id,
                        extra_env=local_extra_env or None,
                    )
                else:
                    slot, warm_hit, latency_ms = await self.backend.claim_slot(identity.owner_sub_hash, session_id)
            except Exception as exc:  # noqa: BLE001
                if local_git_srv is not None:
                    try:
                        await local_git_srv.shutdown()
                    except Exception:  # noqa: BLE001
                        pass
                async with self._lock:
                    cur_p = self._pending_claims_by_owner.get(identity.owner_sub_hash, 1) - 1
                    if cur_p <= 0:
                        self._pending_claims_by_owner.pop(identity.owner_sub_hash, None)
                    else:
                        self._pending_claims_by_owner[identity.owner_sub_hash] = cur_p
                    self._pending_claims_total = max(0, self._pending_claims_total - 1)
                await _reply(503, {"error": f"failed to claim sandbox slot: {exc}"})
                return

            now = time.time()
            sess = ManagedSession(
                session_id=session_id,
                title=title,
                owner_sub_hash=identity.owner_sub_hash,
                owner_username=identity.username,
                slot=slot,
                created_at=now,
                last_activity_at=now,
                claim_latency_ms=latency_ms,
                warm_hit=warm_hit,
                git_identity=git_identity_env,
                git_cred_server=local_git_srv,
                git_loopback_secret=local_git_secret,
            )
            # R2-H4 / L2: Push runtime context BEFORE exposing sess; clean up counters/slot/srv on error!
            try:
                await self._push_session_runtime_to_pod(sess)
            except Exception as exc:  # noqa: BLE001
                if local_git_srv is not None:
                    try:
                        await local_git_srv.shutdown()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    await self.backend.destroy_slot(slot)
                except Exception:  # noqa: BLE001
                    pass
                async with self._lock:
                    cur_p = self._pending_claims_by_owner.get(identity.owner_sub_hash, 1) - 1
                    if cur_p <= 0:
                        self._pending_claims_by_owner.pop(identity.owner_sub_hash, None)
                    else:
                        self._pending_claims_by_owner[identity.owner_sub_hash] = cur_p
                    self._pending_claims_total = max(0, self._pending_claims_total - 1)
                await _reply(503, {"error": f"failed to initialize session runtime context: {exc}"})
                return
            async with self._lock:
                cur_p = self._pending_claims_by_owner.get(identity.owner_sub_hash, 1) - 1
                if cur_p <= 0:
                    self._pending_claims_by_owner.pop(identity.owner_sub_hash, None)
                else:
                    self._pending_claims_by_owner[identity.owner_sub_hash] = cur_p
                self._pending_claims_total = max(0, self._pending_claims_total - 1)
                self._sessions[session_id] = sess
            await _reply(201, sess.to_public_dict(self.label_prefix))
            return

        if path.startswith("/api/sessions/"):
            rest = path[len("/api/sessions/") :]
            parts = rest.split("/")
            session_id = parts[0]
            action = parts[1] if len(parts) >= 2 else None
            sub_id = parts[2] if len(parts) == 3 else None
            if len(parts) > 3 or not SESSION_ID_RE.fullmatch(session_id):
                await _reply(404, {"error": "session not found"})
                return
            if len(parts) == 3 and action != "git-push-grant":
                await _reply(404, {"error": "session not found"})
                return

            sess = self._get_owned_session_or_none(session_id, identity.owner_sub_hash)
            if sess is None:
                await _reply(404, {"error": "session not found"})
                return

            if action is None and method == "GET":
                await _reply(200, sess.to_public_dict(self.label_prefix))
                return

            if action is None and method == "DELETE":
                async with sess.op_lock:
                    async with self._lock:
                        removed = self._sessions.pop(session_id, None)
                    if removed is not None:
                        await self._teardown_session(removed)
                await _reply(200, {"deleted": True, "session_id": session_id})
                return

            if action == "reset" and method == "POST":
                async with sess.op_lock:
                    if self._sessions.get(session_id) is not sess:
                        await _reply(404, {"error": "session not found"})
                        return
                    # R1-M1: Bump generation on Reset VM (invalidates pre-reset tokens while permitting fresh mints!).
                    if self._tab_token_mgr is not None:
                        self._tab_token_mgr.bump_session_generation(sess.session_id)
                    if self._git_push_grants is not None:
                        self._git_push_grants.revoke_session(sess.session_id)
                    if sess.actor_refresh_task is not None and not sess.actor_refresh_task.done():
                        sess.actor_refresh_task.cancel()
                        try:
                            await sess.actor_refresh_task
                        except BaseException:
                            pass
                        sess.actor_refresh_task = None
                    prev_slot = sess.slot
                    prev_slot_id = prev_slot.slot_id
                    if self._wisp_manager is not None:
                        try:
                            await asyncio.wait_for(self._wisp_manager.close_for_session(sess.session_id), timeout=3.0)
                        except Exception:  # noqa: BLE001
                            pass
                    old_clients = list(sess.clients.values())
                    for c in old_clients:
                        c.resetting = True
                        if c.attachment is not None:
                            try:
                                await c.attachment.detach()
                            except Exception:  # noqa: BLE001
                                pass
                            c.attachment = None
                    try:
                        if isinstance(self.backend, (LocalTmuxBackend, LocalPtyBackend)):
                            new_slot, warm_hit, reset_ms = await self.backend.reset_slot(
                                prev_slot,
                                identity.owner_sub_hash,
                                sess.session_id,
                                extra_env=self._local_session_extra_env(sess),
                            )
                        else:
                            new_slot, warm_hit, reset_ms = await self.backend.reset_slot(
                                prev_slot, identity.owner_sub_hash, sess.session_id
                            )
                    except Exception as exc:  # noqa: BLE001
                        # R1-M3: In persistent-per-user mode, prev_slot was already deleted before replacement;
                        # terminate session cleanly instead of reattaching to a deleted pod!
                        if self.desktop_work_volume_mode == "persistent-per-user":
                            async with self._lock:
                                self._sessions.pop(session_id, None)
                            await self._teardown_session(sess)
                            await _reply(503, {"error": f"persistent VM reset failed; session terminated: {exc}"})
                            return
                        # R2-H4 + R3-M2: Restart actor refresh loop and best-effort wipe revoked pod grants on surviving prev_slot!
                        self._ensure_actor_refresh_task(sess, initial_delay=5.0)
                        if (
                            isinstance(self.backend, KubernetesWarmPoolBackend)
                            and self._enable_pod_control_push
                            and self.allowed_git_host
                        ):
                            try:
                                await self.backend.revoke_git_push_grant(prev_slot, revoke_all=True)
                            except Exception:  # noqa: BLE001
                                pass
                        for c in old_clients:
                            c.resetting = False
                            if not c.ws.closed:
                                try:
                                    await self._attach_client_to_slot(c, prev_slot)
                                except Exception:  # noqa: BLE001
                                    pass
                        await _reply(503, {"error": f"throwaway reset failed: {exc}"})
                        return

                    sess.slot = new_slot
                    sess.reset_count += 1
                    sess.last_reset_ms = reset_ms
                    sess.warm_hit = warm_hit
                    sess.last_activity_at = time.time()
                    # L2: Guard runtime push so a local .gitconfig OSError never leaves clients stuck resetting=True.
                    try:
                        await self._push_session_runtime_to_pod(sess)
                    except Exception:  # noqa: BLE001
                        pass

                    reset_event = json.dumps(
                        {
                            "type": "session_reset",
                            "session_id": sess.session_id,
                            "slot_id": new_slot.slot_id,
                            "previous_slot_id": prev_slot_id,
                            "latency_ms": reset_ms,
                            "warm_hit": warm_hit,
                            "reset_count": sess.reset_count,
                        }
                    )
                    for c in list(sess.clients.values()):
                        c.resetting = False
                        if not c.ws.closed:
                            try:
                                await c.ws.send_text(reset_event)
                                await self._attach_client_to_slot(c, sess.slot)
                            except Exception:  # noqa: BLE001
                                pass

                    await _reply(
                        200,
                        {
                            **sess.to_public_dict(self.label_prefix),
                            "previous_slot_id": prev_slot_id,
                            "reset_latency_ms": reset_ms,
                        },
                    )
                return

            if action == "attach-token" and method == "POST":
                if not self.allow_native_attach:
                    await _reply(403, {"error": "native terminal attach is disabled"})
                    return
                token, ttl = self.auth.mint_attach_token(identity, sess.session_id)
                fallback_host = f"{self.host}:{self.bound_port}"
                raw_host = next((v for k, v in headers.items() if k.lower() == "host"), fallback_host)
                host_hdr = raw_host if SAFE_HOST_HEADER_RE.fullmatch(raw_host) else fallback_host
                proto = next(
                    (v.split(",")[0].strip().lower() for k, v in headers.items() if k.lower() == "x-forwarded-proto"),
                    "http",
                )
                scheme = "https" if proto == "https" else "http"
                base_url = f"{scheme}://{host_hdr}{self.base_path}"
                # M1: Native attach uses dedicated `/ws/attach/<session_id>` route.
                ws_path = f"{self.base_path}/ws/attach/{sess.session_id}"
                cli_cmd = (
                    f"nexus-attach "
                    f"--url {shlex.quote(base_url)} --session {shlex.quote(sess.session_id)} "
                    f"--token {shlex.quote(token)}"
                )
                cli_env_cmd = (
                    f"NEXUS_ATTACH_TOKEN={shlex.quote(token)} nexus-attach "
                    f"--url {shlex.quote(base_url)} --session {shlex.quote(sess.session_id)} "
                    f"--token-env NEXUS_ATTACH_TOKEN"
                )
                cli_proxy_cmd = f"{cli_env_cmd} --proxy http://127.0.0.1:8888"
                cli_connect_to_cmd = f"{cli_env_cmd} --connect-to 127.0.0.1:8443"
                await _reply(
                    200,
                    {
                        "session_id": sess.session_id,
                        "token": token,
                        "expires_in": ttl,
                        "ws_path": ws_path,
                        "cli_command": cli_cmd,
                        "cli_env_command": cli_env_cmd,
                        "cli_proxy_command": cli_proxy_cmd,
                        "cli_connect_to_command": cli_connect_to_cmd,
                    },
                )
                return

            if action == "gateway-token" and method == "POST":
                if not self.desktop_enabled or self.desktop_codex_mode != "tab":
                    await _reply(403, {"error": "tab gateway tokens are only enabled when codexMode is 'tab'"})
                    return
                if self._tab_token_mgr is None:
                    await _reply(503, {"error": "tab gateway token manager unavailable for stream name"})
                    return
                ttl_req = TAB_TOKEN_MAX_TTL_SECONDS
                if body:
                    try:
                        parsed_gt = json.loads(body.decode("utf-8"))
                    except Exception:  # noqa: BLE001
                        await _reply(400, {"error": "invalid JSON body"})
                        return
                    if isinstance(parsed_gt, dict) and "ttl_seconds" in parsed_gt:
                        if type(parsed_gt["ttl_seconds"]) is not int:
                            await _reply(400, {"error": "ttl_seconds must be an integer"})
                            return
                        ttl_req = parsed_gt["ttl_seconds"]
                try:
                    tok, ttl = self._tab_token_mgr.mint_token(
                        owner_sub_hash=identity.owner_sub_hash,
                        session_id=sess.session_id,
                        ttl_seconds=ttl_req,
                    )
                except (ValueError, TabGatewayTokenError) as exc:
                    await _reply(400, {"error": str(exc)})
                    return
                await _reply(
                    200,
                    {
                        "session_id": sess.session_id,
                        "token": tok,
                        "expires_in": ttl,
                        "human": False,
                    },
                )
                return

            if action == "delegated-actor" and method == "POST":
                if self._actor_signer is None:
                    await _reply(404, {"error": "delegated actor signing is unavailable in standalone terminal-workbench"})
                    return
                if not self.spiffe_trust_domain:
                    await _reply(400, {"error": "spiffe_trust_domain is not configured"})
                    return
                try:
                    assertion = self._actor_signer.mint(
                        stream=self.stream_name,
                        sub_hash=identity.owner_sub_hash,
                        session_id=sess.session_id,
                        trust_domain=self.spiffe_trust_domain,
                    )
                except DelegatedActorError as exc:
                    await _reply(400, {"error": exc.message})
                    return
                await _reply(
                    200,
                    {
                        "header": DELEGATED_ACTOR_HEADER,
                        "assertion": assertion,
                        "human": False,
                    },
                )
                return

            if action == "git-push-grant" and sub_id is None and method == "POST":
                if self._git_push_grants is None:
                    await _reply(404, {"error": "in-workspace git push grants are not enabled"})
                    return
                try:
                    req_grant = json.loads(body.decode("utf-8")) if body else {}
                except Exception:  # noqa: BLE001
                    await _reply(400, {"error": "invalid JSON body"})
                    return
                if not isinstance(req_grant, dict):
                    await _reply(400, {"error": "JSON body must be an object"})
                    return
                try:
                    reject_client_owner_override(req_grant)
                    grant = self._git_push_grants.issue_push_grant(
                        owner_sub_hash=identity.owner_sub_hash,
                        session_id=sess.session_id,
                        repository=str(req_grant.get("repository") or ""),
                        credential_secret=str(req_grant.get("credential_secret") or ""),
                        credential_username=str(req_grant.get("credential_username") or "oauth2"),
                        scope=str(req_grant.get("scope") or "write:repository"),
                        human_confirmed=req_grant.get("human_confirmed", False),  # type: ignore[arg-type]
                        ttl_seconds=req_grant.get("ttl_seconds", 300),  # type: ignore[arg-type]
                    )
                except AuthError as exc:
                    await _reply(exc.status, {"error": exc.message})
                    return
                except GitPushGrantError as exc:
                    await _reply(exc.status, {"error": exc.code, "message": exc.message})
                    return
                # R2-C1: Unidirectionally push short-lived grant to pod session-agent over TCP 7682 (zero pod->broker!).
                if isinstance(self.backend, KubernetesWarmPoolBackend) and self._enable_pod_control_push:
                    ttl_rem = max(1, int(grant.expires_at - grant.issued_at))
                    try:
                        await self.backend.push_git_push_grant(
                            sess.slot,
                            grant_id=grant.grant_id,
                            repository=grant.repository,
                            credential_secret=grant.credential_secret,
                            credential_username=grant.credential_username,
                            scope=grant.scope,
                            ttl_seconds=ttl_rem,
                        )
                    except Exception as exc:  # noqa: BLE001
                        self._git_push_grants.revoke_grant(
                            grant.grant_id, identity.owner_sub_hash, session_id=sess.session_id
                        )
                        await _reply(503, {"error": f"failed to push git grant to session pod: {exc}"})
                        return
                await _reply(201, grant.to_public_dict())
                return

            if action == "git-push-grant" and sub_id is not None and method == "DELETE":
                if self._git_push_grants is None:
                    await _reply(404, {"error": "in-workspace git push grants are not enabled"})
                    return
                # R3-M2: Verify ownership/existence first, revoke inside pod BEFORE popping broker state
                # so transient pod/network errors return 503 and remain retryable (never silently leaving pod live!).
                if not self._git_push_grants.has_grant(sub_id, identity.owner_sub_hash, session_id=sess.session_id):
                    await _reply(404, {"error": "push grant not found"})
                    return
                if isinstance(self.backend, KubernetesWarmPoolBackend) and self._enable_pod_control_push:
                    try:
                        await self.backend.revoke_git_push_grant(sess.slot, grant_id=sub_id)
                    except Exception as exc:  # noqa: BLE001
                        await _reply(503, {"error": f"failed to revoke git grant in session pod: {exc}"})
                        return
                self._git_push_grants.revoke_grant(sub_id, identity.owner_sub_hash, session_id=sess.session_id)
                await _reply(200, {"revoked": True, "grant_id": sub_id})
                return

        await _reply(404, {"error": "not found"})

    async def _attach_client_to_slot(self, client: ConnectedClient, slot: SlotHandle) -> None:
        def _on_output(chunk: bytes) -> None:
            if client.out_queue.full():
                try:
                    client.out_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                client.out_queue.put_nowait(chunk)
            except asyncio.QueueFull:
                pass

        def _on_exit() -> None:
            # M2: Propagate unexpected PTY exit cleanly (never drop None sentinel; skip planned reset detach).
            if client.resetting:
                return
            if client.out_queue.full():
                try:
                    client.out_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                client.out_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

        client.attachment = await self.backend.attach_client(
            slot,
            on_output=_on_output,
            on_exit=_on_exit,
            cols=client.cols,
            rows=client.rows,
        )

    async def _handle_ws_upgrade(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        session_id: str,
        *,
        attach_only: bool,
    ) -> bool:
        try:
            ws_key = validate_ws_upgrade_headers(headers)
        except WebSocketError as exc:
            await self._send_json(writer, 400, {"error": str(exc)})
            return False

        if not SESSION_ID_RE.fullmatch(session_id):
            await self._send_json(writer, 404, {"error": "session not found"})
            return False

        lower = {k.lower(): v.strip() for k, v in headers.items()}
        raw_auth = lower.get("authorization", "")
        bearer_token = raw_auth[7:].strip() if raw_auth.lower().startswith("bearer ") else ""
        # Primary header is X-Nexus-Attach-Token (forwarded untouched by apps-login --skip-auth-strip-headers=true);
        # Authorization: Bearer is supported as secondary fallback.
        attach_token = lower.get("x-nexus-attach-token", "") or bearer_token

        try:
            if attach_only:
                # M1 + SPEC.md §5.10 (R2-L3): `/ws/attach/<id>` exempts missing Origin (native CLI),
                # rejects mismatched Origin if present, and accepts ONLY single-use HMAC attach token.
                validate_same_origin(headers, require_origin=False, require_origin_or_xhr=False)
                if not self.allow_native_attach:
                    raise AuthError(403, "native terminal attach is disabled")
                if not attach_token:
                    raise AuthError(401, "single-use attach token required on /ws/attach/")
                identity = self.auth.consume_attach_token(attach_token, session_id)
                client_kind = "cli"
            else:
                # M1 + SPEC.md §5.10: `/ws/sessions/<id>` requires non-empty same-origin Origin (CSWSH guard)
                # and authenticates strictly via apps-login / dev-cookie (never attach tokens).
                validate_same_origin(headers, require_origin=True)
                identity = self.auth.authenticate_http(headers)
                client_kind = "browser"
        except AuthError as exc:
            await self._send_json(writer, exc.status, {"error": exc.message})
            return False

        sess = self._get_owned_session_or_none(session_id, identity.owner_sub_hash)
        if sess is None:
            await self._send_json(writer, 404, {"error": "session not found"})
            return False

        # M2 + M5: Guard client cap and attachment against concurrent reset/DELETE via sess.op_lock.
        async with sess.op_lock:
            if self._sessions.get(session_id) is not sess:
                await self._send_json(writer, 404, {"error": "session not found"})
                return False
            wisp_count = self._wisp_manager.count_for_session(session_id) if self._wisp_manager is not None else 0
            if len(sess.clients) + wisp_count + sess.pending_wisp_connects >= MAX_CLIENTS_PER_SESSION:
                await self._send_json(writer, 429, {"error": "max concurrent clients per session reached"})
                return False

            accept = compute_accept_key(ws_key)
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "Cache-Control: no-store\r\n\r\n"
            )
            writer.write(resp.encode("ascii"))
            await writer.drain()

            ws = AsyncWebSocketServerConn(
                reader,
                writer,
                drain_timeout=self.ws_drain_timeout,
                close_timeout=self.ws_close_timeout,
            )
            client = ConnectedClient(client_id=f"c-{secrets.token_hex(4)}", kind=client_kind, ws=ws)
            sess.clients[client.client_id] = client
            sess.last_activity_at = time.time()
            try:
                await self._attach_client_to_slot(client, sess.slot)
            except Exception:
                sess.clients.pop(client.client_id, None)
                await ws.close(1011, "attach failed")
                return True

        loop = asyncio.get_running_loop()
        pump_task: asyncio.Task[None] | None = None

        async def _pump_output() -> None:
            while not ws.closed:
                chunk = await client.out_queue.get()
                if chunk is None:
                    # M2: Propagate unexpected PTY exit cleanly to client.
                    try:
                        await ws.send_text(
                            json.dumps(
                                {
                                    "type": "session_closed",
                                    "session_id": sess.session_id,
                                    "reason": "pty exited",
                                }
                            )
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    await ws.close(1000, "pty exited")
                    return
                await ws.send_binary(chunk)

        try:
            await ws.send_text(
                json.dumps(
                    {
                        "type": "ready",
                        "session_id": sess.session_id,
                        "slot_id": sess.slot.slot_id,
                        "backend": sess.slot.backend,
                        "cols": client.cols,
                        "rows": client.rows,
                        "clients": [
                            {"client_id": c.client_id, "kind": c.kind, "cols": c.cols, "rows": c.rows}
                            for c in sess.clients.values()
                        ],
                    }
                )
            )
            await self._broadcast_clients(sess)
            pump_task = loop.create_task(_pump_output())
            ws_deadline = time.monotonic() + float(self.max_ws_lifetime_seconds)

            async def _expire_ws() -> None:
                try:
                    await asyncio.wait_for(
                        ws.send_text(
                            json.dumps(
                                {
                                    "type": "auth_expired",
                                    "session_id": sess.session_id,
                                    "reason": "max websocket lifetime reached; re-authenticate",
                                }
                            )
                        ),
                        timeout=self.ws_close_timeout,
                    )
                except Exception:  # noqa: BLE001
                    pass
                await ws.close(4401, "auth expired")

            while not ws.closed:
                remaining = ws_deadline - time.monotonic()
                if remaining <= 0:
                    await _expire_ws()
                    break
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=remaining)
                except asyncio.TimeoutError:
                    await _expire_ws()
                    break
                sess.last_activity_at = time.time()
                if msg.opcode == OP_BINARY:
                    if client.attachment is not None:
                        await client.attachment.write(msg.payload)
                elif msg.opcode == OP_TEXT:
                    try:
                        ctrl = json.loads(msg.text)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ctrl, dict):
                        continue
                    ctype = ctrl.get("type")
                    if ctype == "resize":
                        try:
                            cols = max(20, min(500, int(ctrl.get("cols", DEFAULT_COLS))))
                            rows = max(5, min(200, int(ctrl.get("rows", DEFAULT_ROWS))))
                        except (TypeError, ValueError):
                            continue
                        client.cols = cols
                        client.rows = rows
                        if client.attachment is not None:
                            await client.attachment.resize(cols, rows)
                    elif ctype == "input" and isinstance(ctrl.get("data"), str):
                        if client.attachment is not None:
                            await client.attachment.write(ctrl["data"].encode("utf-8"))
                    elif ctype == "ping":
                        await ws.send_text(json.dumps({"type": "pong"}))
        except (WebSocketClosed, WebSocketError):
            pass
        finally:
            sess.clients.pop(client.client_id, None)
            if pump_task is not None:
                pump_task.cancel()
                try:
                    await pump_task
                except BaseException:
                    pass
            if client.attachment is not None:
                try:
                    await client.attachment.detach()
                except Exception:  # noqa: BLE001
                    pass
                client.attachment = None
            await ws.close(1000, "")
            await self._broadcast_clients(sess)
        return True

    def _resolve_desktop_static_file(self, rel_path: str) -> Path | None:
        """Resolves a relative asset path strictly inside `self.desktop_static_dir` (zero traversal/symlink escape)."""
        decoded = unquote(rel_path)
        if not decoded or "\x00" in decoded or "\\" in decoded or decoded.startswith("/"):
            return None
        parts = [p for p in decoded.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            return None
        root = self.desktop_static_dir.resolve()
        cur = root
        for comp in parts:
            nxt = cur / comp
            if nxt.is_symlink():
                target = nxt.resolve()
                try:
                    target.relative_to(root)
                except ValueError:
                    return None
                cur = target
            else:
                cur = nxt
        resolved = cur.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            return None
        if not resolved.is_file():
            return None
        return resolved

    def _render_desktop_index_html(self) -> bytes:
        index_html = (DESKTOP_UI_DIR / "index.html").read_text(encoding="utf-8")
        handover_at = compute_handover_seconds(self.max_ws_lifetime_seconds)
        terminal_href = f"{self.base_path}/" if self.base_path else "/"
        terminal_label = f"{self.base_path}/" if self.base_path else "/terminal/"
        replacements = {
            "__DESKTOP_PATH__": html.escape(self.desktop_path, quote=True),
            "__TERMINAL_PATH__": html.escape(self.base_path or "/terminal", quote=True),
            "__TERMINAL_HREF__": html.escape(terminal_href, quote=True),
            "__TERMINAL_LABEL__": html.escape(terminal_label, quote=True),
            "__STREAM_NAME__": html.escape(self.stream_name, quote=True),
            "__FACTORY_NAME__": html.escape(self.auth.factory_name or "", quote=True),
            "__CONNECT_URL__": html.escape(self.connect_url, quote=True),
            "__STORAGE_MODE__": html.escape(self.desktop_storage_mode, quote=True),
            "__ROUTING_JUDGE__": html.escape(self.desktop_routing_judge, quote=True),
            "__MAX_WS_LIFETIME__": str(self.max_ws_lifetime_seconds),
            "__HANDOVER_AT__": str(handover_at),
        }
        rendered = index_html
        for token, value in replacements.items():
            rendered = rendered.replace(token, value)
        return rendered.encode("utf-8")

    async def _handle_desktop_request(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        raw_path: str,
        raw_query: str,
        headers: dict[str, str],
        body: bytes,
    ) -> bool:
        if raw_path == self.desktop_path:
            await self._send_redirect(writer, f"{self.desktop_path}/", desktop_headers=True)
            return False

        subpath = raw_path[len(self.desktop_path) :] or "/"

        # 1. Desktop shell UI assets (strict hardcoded allowlist, COOP/COEP + Desktop CSP).
        if method == "GET" and subpath in DESKTOP_UI_ASSETS:
            filename, ctype = DESKTOP_UI_ASSETS[subpath]
            asset_path = DESKTOP_UI_DIR / filename
            await self._send_response(
                writer,
                200,
                "OK",
                asset_path.read_bytes(),
                content_type=ctype,
                desktop_headers=True,
            )
            return False

        # 2. Same-origin pre-baked Unkernel static bundle (`<desktop.path>static/...`).
        if method in ("GET", "HEAD") and subpath.startswith("/static/"):
            rel = subpath[len("/static/") :]
            target = self._resolve_desktop_static_file(rel)
            if target is None:
                if method == "HEAD":
                    await self._send_response(
                        writer,
                        404,
                        "Not Found",
                        b"",
                        content_type="application/json; charset=utf-8",
                        desktop_headers=True,
                        static_frame=True,
                    )
                else:
                    await self._send_json(
                        writer,
                        404,
                        {"error": "static asset not found"},
                        desktop_headers=True,
                        static_frame=True,
                    )
                return False
            await self._send_desktop_static_file(writer, method, target, headers)
            return False

        # 3. Same-origin pre-expiry OIDC ping (`GET <desktop.path>api/auth/ping`).
        if method == "GET" and subpath == "/api/auth/ping":
            try:
                validate_same_origin(headers, require_origin=False, require_origin_or_xhr=False)
                identity = self.auth.authenticate_http(headers)
            except AuthError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message}, desktop_headers=True)
                return False
            await self._send_json(
                writer,
                200,
                {
                    "ok": True,
                    "sub_hash": identity.owner_sub_hash,
                    "expires_in_s": self.max_ws_lifetime_seconds,
                    "handover_at_s": compute_handover_seconds(self.max_ws_lifetime_seconds),
                    "storage_mode": self.desktop_storage_mode,
                    "routing_judge": self.desktop_routing_judge,
                },
                desktop_headers=True,
            )
            return False

        # 4. Broker-locked Wisp v1 WebSocket multiplexer (`WS <desktop.path>ws/wisp/<session_id>`).
        if method == "GET" and subpath.startswith("/ws/wisp/"):
            session_id = subpath[len("/ws/wisp/") :]
            return await self._handle_wisp_ws_upgrade(reader, writer, headers, session_id, raw_query)

        # 5. Authenticated Hybrid Desktop root `<desktop.path>/`.
        if method == "GET" and subpath == "/":
            try:
                self.auth.authenticate_http(headers)
            except AuthError as exc:
                if self.auth.dev_login and exc.status == 401:
                    await self._send_redirect(writer, f"{self.base_path}/login", desktop_headers=True)
                    return False
                await self._send_json(writer, exc.status, {"error": exc.message}, desktop_headers=True)
                return False
            await self._send_response(
                writer,
                200,
                "OK",
                self._render_desktop_index_html(),
                content_type="text/html; charset=utf-8",
                desktop_headers=True,
                clear_storage_boot=True,
            )
            return False

        # 6. Shared per-person session REST API under `<desktop.path>api/...`.
        if subpath.startswith("/api/"):
            try:
                identity = self.auth.authenticate_http(headers)
            except AuthError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message}, desktop_headers=True)
                return False
            if method in ("POST", "DELETE", "PUT", "PATCH"):
                try:
                    validate_same_origin(headers, require_origin_or_xhr=True)
                except AuthError as exc:
                    await self._send_json(writer, exc.status, {"error": exc.message}, desktop_headers=True)
                    return False
            await self._handle_api(writer, method, subpath, headers, body, identity, desktop_headers=True)
            return False

        await self._send_json(writer, 404, {"error": "not found"}, desktop_headers=True)
        return False

    async def _handle_wisp_ws_upgrade(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        session_id: str,
        raw_query: str,
    ) -> bool:
        try:
            ws_key = validate_ws_upgrade_headers(headers)
        except WebSocketError as exc:
            await self._send_json(writer, 400, {"error": str(exc)}, desktop_headers=True)
            return False

        if not SESSION_ID_RE.fullmatch(session_id):
            await self._send_json(writer, 404, {"error": "session not found"}, desktop_headers=True)
            return False

        try:
            # Strict CSWSH Origin enforcement + verified apps-login/dev-cookie auth.
            validate_same_origin(headers, require_origin=True)
            identity = self.auth.authenticate_http(headers)
        except AuthError as exc:
            await self._send_json(writer, exc.status, {"error": exc.message}, desktop_headers=True)
            return False

        sess = self._get_owned_session_or_none(session_id, identity.owner_sub_hash)
        if sess is None:
            await self._send_json(writer, 404, {"error": "session not found"}, desktop_headers=True)
            return False

        qs = parse_qs(raw_query, keep_blank_values=False)
        raw_epoch = (qs.get("epoch") or ["1"])[0].strip()
        if not raw_epoch.isdigit():
            await self._send_json(writer, 400, {"error": "invalid epoch parameter"}, desktop_headers=True)
            return False
        epoch = int(raw_epoch)
        if epoch < 1 or epoch > 1_000_000:
            await self._send_json(writer, 400, {"error": "out-of-range epoch parameter"}, desktop_headers=True)
            return False
        handover_prev = (qs.get("handover") or [""])[0].strip() or None

        reserved_handover_mux: WispMuxSession | None = None
        if handover_prev is not None:
            # L1: Allow at most 1 pending handover socket per mux (409 on concurrent duplicate).
            target, ho_status = await self._wisp_manager.reserve_handover(
                prev_conn_id=handover_prev,
                session_id=sess.session_id,
                owner_sub_hash=identity.owner_sub_hash,
                new_epoch=epoch,
            )
            if ho_status == "conflict":
                await self._send_json(
                    writer,
                    409,
                    {"error": "another handover is already in progress for this connection"},
                    desktop_headers=True,
                )
                return False
            if target is None:
                await self._send_json(
                    writer,
                    404,
                    {"error": "handover connection not found or epoch not advancing"},
                    desktop_headers=True,
                )
                return False
            reserved_handover_mux = target

        reserved_wisp_slot = False
        released_handover = False

        async def _release_handover_once() -> None:
            nonlocal released_handover
            if reserved_handover_mux is not None and not released_handover:
                released_handover = True
                await self._wisp_manager.release_handover_reservation(reserved_handover_mux)

        try:
            async with sess.op_lock:
                if self._sessions.get(session_id) is not sess:
                    await self._send_json(writer, 404, {"error": "session not found"}, desktop_headers=True)
                    return False
                # R1-M4: Enforce per-session client cap across PTY + Wisp muxes (exempting in-place HANDOVER).
                if handover_prev is None:
                    active_total = (
                        len(sess.clients)
                        + self._wisp_manager.count_for_session(session_id)
                        + sess.pending_wisp_connects
                    )
                    if active_total >= MAX_CLIENTS_PER_SESSION:
                        await self._send_json(
                            writer,
                            429,
                            {"error": "max concurrent clients per session reached"},
                            desktop_headers=True,
                        )
                        return False
                    sess.pending_wisp_connects += 1
                    reserved_wisp_slot = True
                slot = sess.slot
                gw_stream_factory: (
                    Callable[[int, OnStreamDataAsync, OnStreamCloseAsync], Awaitable[WispUpstreamStream]] | None
                ) = None
                if self.desktop_codex_mode == "tab" and self._tab_token_mgr is not None:
                    tab_mgr = self._tab_token_mgr
                    owner_h = identity.owner_sub_hash
                    sid_ref = sess.session_id

                    def _verify_tab_tok(tok: str) -> None:
                        tab_mgr.verify_token(tok, expected_owner_sub_hash=owner_h, expected_session_id=sid_ref)

                    async def _relay_tab_gateway(
                        target_path: str,
                        clean_hdrs: Mapping[str, str],
                        req_body: bytes,
                        emit_chunk: Callable[[bytes], Awaitable[bool]],
                    ) -> None:
                        if target_path not in self._allowed_gateway_paths:
                            raise PermissionError(f"gateway path {target_path!r} refused by W10 route tier")
                        if isinstance(
                            self.backend, KubernetesWarmPoolBackend
                        ) and self.backend.has_gateway_control_endpoint(slot):
                            await self.backend.proxy_tab_gateway_request(
                                slot,
                                path=target_path,
                                headers=clean_hdrs,
                                body=req_body,
                                emit_chunk=emit_chunk,
                            )
                            return
                        if self._tab_gateway_forwarder_url:
                            parsed_fwd = urlsplit(self._tab_gateway_forwarder_url)
                            assert parsed_fwd.hostname is not None and parsed_fwd.port is not None
                            fwd_reader, fwd_writer = await asyncio.wait_for(
                                asyncio.open_connection(parsed_fwd.hostname, parsed_fwd.port),
                                timeout=10.0,
                            )
                            try:
                                hdr_lines = [
                                    f"POST {target_path} HTTP/1.1",
                                    f"Host: {parsed_fwd.netloc}",
                                    f"Content-Length: {len(req_body)}",
                                    "Connection: close",
                                ]
                                for hk, hv in clean_hdrs.items():
                                    hdr_lines.append(f"{hk}: {hv}")
                                fwd_writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + req_body)
                                await fwd_writer.drain()
                                while True:
                                    chunk = await asyncio.wait_for(fwd_reader.read(65536), timeout=300.0)
                                    if not chunk:
                                        break
                                    if not await emit_chunk(chunk):
                                        break
                            finally:
                                try:
                                    fwd_writer.close()
                                    await fwd_writer.wait_closed()
                                except Exception:  # noqa: BLE001
                                    pass
                            return
                        raise RuntimeError("no gateway forwarder available for tab gateway proxy")

                    async def _make_gw_stream(
                        stream_id: int,
                        on_data: OnStreamDataAsync,
                        on_close: OnStreamCloseAsync,
                    ) -> WispUpstreamStream:
                        return LockedTabGatewayWispStream(
                            stream_id,
                            on_data,
                            on_close,
                            verify_tab_token=_verify_tab_tok,
                            relay_fn=_relay_tab_gateway,
                            allowed_paths=self._allowed_gateway_paths,
                        )

                    gw_stream_factory = _make_gw_stream

                if isinstance(self.backend, KubernetesWarmPoolBackend):
                    k8s_backend = self.backend
                    stream_factory = build_agent_ws_stream_factory(
                        lambda channel: k8s_backend.open_desktop_channel(slot, channel),
                        gateway_stream_factory=gw_stream_factory,
                    )
                else:
                    stream_factory = build_local_stream_factory(
                        slot.workspace_dir,
                        slot.slot_id,
                        home_dir=slot.home_dir,
                        tmp_dir=slot.tmp_dir,
                        extra_env=self._local_session_extra_env(sess),
                        gateway_stream_factory=gw_stream_factory,
                    )

                accept = compute_accept_key(ws_key)
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "Cache-Control: no-store\r\n\r\n"
                )
                try:
                    writer.write(resp.encode("ascii"))
                    await writer.drain()
                except Exception:
                    if reserved_wisp_slot:
                        sess.pending_wisp_connects = max(0, sess.pending_wisp_connects - 1)
                    raise

            ws = AsyncWebSocketServerConn(
                reader,
                writer,
                drain_timeout=self.ws_drain_timeout,
                close_timeout=self.ws_close_timeout,
            )

            def _touch_activity() -> None:
                sess.last_activity_at = time.time()

            released_pending = False

            def _release_pending() -> None:
                nonlocal released_pending, released_handover
                if reserved_wisp_slot and not released_pending:
                    released_pending = True
                    sess.pending_wisp_connects = max(0, sess.pending_wisp_connects - 1)
                if reserved_handover_mux is not None and not released_handover:
                    released_handover = True
                    reserved_handover_mux.pending_handover = False

            try:
                await serve_wisp_connection(
                    manager=self._wisp_manager,
                    ws=ws,
                    session_id=sess.session_id,
                    owner_sub_hash=identity.owner_sub_hash,
                    epoch=epoch,
                    handover_prev_conn_id=handover_prev,
                    stream_factory=stream_factory,
                    max_ws_lifetime_seconds=self.max_ws_lifetime_seconds,
                    ws_close_timeout=self.ws_close_timeout,
                    on_activity=_touch_activity,
                    on_registered=_release_pending,
                )
            finally:
                _release_pending()
            return True
        finally:
            await _release_handover_once()


def _load_broker_config_file(config_file: str | None) -> dict[str, Any]:
    if not config_file:
        return {}
    p = Path(config_file)
    if not p.is_file():
        raise FileNotFoundError(f"broker config file not found: {config_file}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("broker config file must contain a JSON object")
    return data


def build_backend_from_args(args: argparse.Namespace, cfg: dict[str, Any]) -> RuntimeBackend:
    if args.backend == "k8s":
        if cfg:
            pod_cfg = SessionPodConfig.from_config_dict(cfg)
            ns = str(cfg.get("namespace") or args.k8s_namespace)
            label_prefix = str(cfg.get("labelPrefix") or args.label_prefix)
            warm_size = int(cfg.get("warmPoolSize", args.warm_pool_size))
        else:
            node_sel: dict[str, str] = {}
            if args.k8s_node_selector:
                node_sel = json.loads(args.k8s_node_selector)
            pod_cfg = SessionPodConfig(
                image=args.k8s_session_image,
                agent_port=args.k8s_agent_port,
                runtime_class_name=args.k8s_runtime_class,
                task_label=args.k8s_task_label,
                node_selector=node_sel,
            )
            ns = args.k8s_namespace
            label_prefix = args.label_prefix
            warm_size = args.warm_pool_size
        return KubernetesWarmPoolBackend(
            namespace=ns,
            pod_config=pod_cfg,
            label_prefix=label_prefix,
            warm_pool_size=warm_size,
        )
    tpl = Path(args.workspace_template) if args.workspace_template else None
    state = Path(args.state_dir) if args.state_dir else None
    if args.backend == "local-tmux":
        return LocalTmuxBackend(
            warm_pool_size=args.warm_pool_size,
            state_dir=state,
            workspace_template=tpl,
        )
    if args.backend == "local-pty":
        return LocalPtyBackend(
            warm_pool_size=args.warm_pool_size,
            state_dir=state,
            workspace_template=tpl,
        )
    if shutil.which("tmux"):
        return LocalTmuxBackend(
            warm_pool_size=args.warm_pool_size,
            state_dir=state,
            workspace_template=tpl,
        )
    return LocalPtyBackend(
        warm_pool_size=args.warm_pool_size,
        state_dir=state,
        workspace_template=tpl,
    )


async def _run_broker(args: argparse.Namespace) -> int:
    cluster_mode = os.environ.get("NEXUS_CLUSTER_MODE") == "1"
    if cluster_mode and args.dev_login:
        print("error: --dev-login is strictly forbidden when NEXUS_CLUSTER_MODE=1", file=sys.stderr)
        return 2
    try:
        validate_dev_login_bind(args.host, args.dev_login)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # H5: Refuse unguarded header auth on local backends unless NEXUS_CLUSTER_MODE=1 or explicit loopback test flag.
    if args.allow_unverified_local_headers and not is_strict_loopback_host(args.host):
        print(
            f"error: --allow-unverified-local-headers is restricted to loopback hosts; refused bind host {args.host!r}",
            file=sys.stderr,
        )
        return 2
    if args.backend != "k8s" and not args.dev_login and not cluster_mode and not args.allow_unverified_local_headers:
        print(
            "error: local backend without --dev-login refuses unverified X-Forwarded-* headers; "
            "pass --dev-login for loopback dev SSO (or --allow-unverified-local-headers for offline tests)",
            file=sys.stderr,
        )
        return 2

    try:
        cfg = _load_broker_config_file(args.config_file)
    except Exception as exc:  # noqa: BLE001
        print(f"error: failed to load --config-file: {exc}", file=sys.stderr)
        return 2

    cfg_roles = cfg.get("roles")
    if isinstance(cfg_roles, list) and cfg_roles:
        allowed_roles = tuple(str(r).strip() for r in cfg_roles if str(r).strip())
    else:
        allowed_roles = tuple(r.strip() for r in (args.allowed_roles or "").split(",") if r.strip())

    group_scheme = str(cfg.get("groupScheme") or args.group_scheme or "").strip()
    factory_name = str(cfg.get("factoryName") or args.factory_name or "").strip()
    stream_name = str(cfg.get("streamName") or args.stream_name or "workbench").strip()
    connect_url = str(cfg.get("connectUrl") or args.connect_url or "").strip()
    label_prefix = str(cfg.get("labelPrefix") or args.label_prefix or "nexus.workspace").strip()
    base_path = str(cfg.get("path") or args.base_path or "").rstrip("/")
    max_per_user = int(cfg.get("maxSessionsPerUser", args.max_sessions_per_user))
    max_total = int(cfg.get("maxTotalSessions", args.max_total_sessions))
    idle_mins = int(cfg.get("idleTimeoutMinutes", args.idle_timeout_minutes))
    max_ws_life = int(cfg.get("maxWsLifetimeSeconds", args.max_ws_lifetime_seconds))
    warm_size = int(cfg.get("warmPoolSize", args.warm_pool_size))
    allow_native = bool(cfg.get("allowNativeAttach", not args.no_native_attach))
    cockpit_split = bool(cfg.get("cockpitSplitPane", not args.no_cockpit_split_pane))

    desktop_cfg = cfg.get("desktop") if isinstance(cfg.get("desktop"), dict) else {}
    desktop_enabled = bool(desktop_cfg.get("enabled", args.desktop_enabled))
    desktop_path = str(desktop_cfg.get("path") or args.desktop_path or "/desktop/").strip()
    raw_static_dir = desktop_cfg.get("staticAssetsDir") or args.desktop_static_dir
    desktop_static_dir = Path(str(raw_static_dir)) if raw_static_dir else None
    desktop_storage_mode = str(desktop_cfg.get("storageMode") or args.desktop_storage_mode or "ephemeral").strip()
    desktop_routing_judge = str(desktop_cfg.get("routingJudge") or args.desktop_routing_judge or "table-only").strip()
    desktop_codex_mode = str(desktop_cfg.get("codexMode") or args.desktop_codex_mode or "pod").strip()
    desktop_data_class = str(desktop_cfg.get("dataClass") or args.desktop_data_class or "").strip()
    if "hostedModelClearance" in desktop_cfg:
        raw_clearance = desktop_cfg.get("hostedModelClearance")
    else:
        raw_clearance = args.desktop_hosted_model_clearance
    desktop_clearance = str(raw_clearance).strip() if raw_clearance is not None and str(raw_clearance).strip() else None
    raw_classes = desktop_cfg.get("dataClasses")
    if isinstance(raw_classes, list) and raw_classes:
        desktop_data_classes = tuple(str(c).strip() for c in raw_classes if str(c).strip())
    else:
        desktop_data_classes = tuple(c.strip() for c in (args.desktop_data_classes or "").split(",") if c.strip()) or (
            "public",
            "normal",
            "confidential",
        )
    wv_cfg = desktop_cfg.get("workVolume") if isinstance(desktop_cfg.get("workVolume"), dict) else {}
    desktop_work_volume_mode = str(wv_cfg.get("mode") or args.desktop_work_volume_mode or "ephemeral").strip()
    gw_cfg = desktop_cfg.get("gateway") if isinstance(desktop_cfg.get("gateway"), dict) else {}
    spiffe_trust_domain = str(gw_cfg.get("trustDomain") or args.spiffe_trust_domain or "").strip()
    actor_key_file = str(gw_cfg.get("delegatedActorKeyFile") or args.delegated_actor_key_file or "").strip()
    actor_alg = str(gw_cfg.get("delegatedActorAlg") or args.delegated_actor_alg or "auto").strip()
    git_cfg = desktop_cfg.get("git") if isinstance(desktop_cfg.get("git"), dict) else {}
    allowed_git_host = str(git_cfg.get("allowedHost") or args.allowed_git_host or "").strip()

    try:
        actor_signer: DelegatedActorSigner | None = None
        if actor_key_file:
            if not _DESKTOP_AVAILABLE or load_delegated_actor_signer_from_file is None:
                raise RuntimeError(
                    "desktop delegated_actor module is required when delegatedActorKeyFile is configured"
                )
            actor_signer = load_delegated_actor_signer_from_file(Path(actor_key_file), algorithm=actor_alg)
        elif os.environ.get("NEXUS_CLUSTER_MODE") == "1" and desktop_enabled and bool(gw_cfg.get("enabled")):
            raise ValueError(
                "delegatedActorKeyFile (--delegated-actor-key-file / desktop.gateway.delegatedActorKeySecret) "
                "is required in cluster mode when desktop.gateway.enabled is true (R2-M1)"
            )
        auth = Authenticator(
            dev_login=args.dev_login,
            allowed_roles=allowed_roles,
            group_scheme=group_scheme,
            factory_name=factory_name,
            stream_name=stream_name,
        )
        backend = build_backend_from_args(args, cfg)
        broker = TerminalBroker(
            host=args.host,
            port=args.port,
            backend=backend,
            authenticator=auth,
            max_sessions_per_user=max_per_user,
            max_total_sessions=max_total,
            idle_timeout_minutes=idle_mins,
            max_ws_lifetime_seconds=max_ws_life,
            allow_native_attach=allow_native,
            cockpit_split_pane=cockpit_split,
            base_path=base_path,
            label_prefix=label_prefix,
            stream_name=stream_name,
            connect_url=connect_url,
            desktop_enabled=desktop_enabled,
            desktop_path=desktop_path,
            desktop_static_dir=desktop_static_dir,
            desktop_storage_mode=desktop_storage_mode,
            desktop_routing_judge=desktop_routing_judge,
            desktop_codex_mode=desktop_codex_mode,
            desktop_data_class=desktop_data_class,
            desktop_hosted_model_clearance=desktop_clearance,
            desktop_data_classes=desktop_data_classes,
            desktop_work_volume_mode=desktop_work_volume_mode,
            spiffe_trust_domain=spiffe_trust_domain,
            allowed_git_host=allowed_git_host,
            delegated_actor_signer=actor_signer,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"error: invalid broker configuration: {exc}", file=sys.stderr)
        return 2

    await broker.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    ready_payload: dict[str, object] = {
        "event": "broker_ready",
        "host": broker.host,
        "port": broker.bound_port,
        "backend": broker.backend.backend_name,
        "dev_login": broker.auth.dev_login,
        "warm_pool_size": warm_size,
        "base_path": broker.base_path or "/",
    }
    if broker.desktop_enabled:
        ready_payload["desktop_enabled"] = True
        ready_payload["desktop_path"] = f"{broker.desktop_path}/"
    print(json.dumps(ready_payload), flush=True)
    try:
        await stop_event.wait()
    finally:
        await broker.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nexus Per-Stream Multi-Person Terminal Broker.")
    parser.add_argument("--config-file", default=os.environ.get("NEXUS_BROKER_CONFIG_FILE") or None)
    parser.add_argument("--host", default=os.environ.get("NEXUS_BROKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NEXUS_BROKER_PORT", "7681")))
    parser.add_argument(
        "--backend",
        choices=("auto", "local-tmux", "local-pty", "k8s"),
        default=os.environ.get("NEXUS_BROKER_BACKEND", "auto"),
    )
    parser.add_argument("--warm-pool-size", type=int, default=int(os.environ.get("NEXUS_WARM_POOL_SIZE", "3")))
    parser.add_argument(
        "--max-sessions-per-user",
        type=int,
        default=int(os.environ.get("NEXUS_MAX_SESSIONS_PER_USER", "4")),
    )
    parser.add_argument(
        "--max-total-sessions",
        type=int,
        default=int(os.environ.get("NEXUS_MAX_TOTAL_SESSIONS", "16")),
    )
    parser.add_argument(
        "--idle-timeout-minutes",
        type=int,
        default=int(os.environ.get("NEXUS_IDLE_TIMEOUT_MINUTES", "60")),
    )
    parser.add_argument(
        "--max-ws-lifetime-seconds",
        type=int,
        default=int(os.environ.get("NEXUS_MAX_WS_LIFETIME_SECONDS", str(MAX_WS_LIFETIME_SECONDS_LIMIT))),
    )
    parser.add_argument("--no-native-attach", action="store_true")
    parser.add_argument("--no-cockpit-split-pane", action="store_true")
    parser.add_argument("--allowed-roles", default=os.environ.get("NEXUS_ALLOWED_ROLES", ""))
    parser.add_argument("--group-scheme", default=os.environ.get("NEXUS_GROUP_SCHEME", ""))
    parser.add_argument("--factory-name", default=os.environ.get("NEXUS_FACTORY_NAME", ""))
    parser.add_argument("--workspace-template", default=os.environ.get("NEXUS_WORKSPACE_TEMPLATE") or None)
    parser.add_argument("--state-dir", default=os.environ.get("NEXUS_STATE_DIR") or None)
    parser.add_argument("--dev-login", action="store_true", help="Loopback-only local demo persona login.")
    parser.add_argument(
        "--allow-unverified-local-headers",
        action="store_true",
        help="Offline test-only opt-in to accept X-Forwarded-* headers on local backends.",
    )
    parser.add_argument("--base-path", default=os.environ.get("NEXUS_BASE_PATH", ""))
    parser.add_argument("--label-prefix", default=os.environ.get("NEXUS_LABEL_PREFIX", "nexus.workspace"))
    parser.add_argument("--stream-name", default=os.environ.get("NEXUS_STREAM_NAME", "workbench"))
    parser.add_argument("--connect-url", default=os.environ.get("NEXUS_CONNECT_URL", ""))
    # Kubernetes backend overrides (normally supplied via --config-file from ConfigMap/terminal-broker-config)
    parser.add_argument("--k8s-namespace", default=os.environ.get("NEXUS_TERMINAL_NAMESPACE", "terminal-workbench"))
    parser.add_argument(
        "--k8s-agent-port", type=int, default=int(os.environ.get("NEXUS_AGENT_PORT", str(AGENT_DEFAULT_PORT)))
    )
    parser.add_argument("--k8s-session-image", default=os.environ.get("NEXUS_SESSION_IMAGE", ""))
    parser.add_argument("--k8s-runtime-class", default=os.environ.get("NEXUS_RUNTIME_CLASS", ""))
    parser.add_argument("--k8s-task-label", default=os.environ.get("NEXUS_TASK_LABEL", ""))
    parser.add_argument("--k8s-node-selector", default=os.environ.get("NEXUS_SESSION_NODE_SELECTOR", ""))
    # Opt-in Hybrid Desktop runtime flags (WS-UX-4c, #184)
    parser.add_argument(
        "--desktop-enabled",
        action="store_true",
        default=os.environ.get("NEXUS_DESKTOP_ENABLED") == "1",
        help="Enable opt-in Hybrid Desktop routes under --desktop-path (default: disabled).",
    )
    parser.add_argument("--desktop-path", default=os.environ.get("NEXUS_DESKTOP_PATH", "/desktop/"))
    parser.add_argument("--desktop-static-dir", default=os.environ.get("NEXUS_DESKTOP_STATIC_DIR") or None)
    parser.add_argument(
        "--desktop-storage-mode",
        choices=("ephemeral", "browser-cache"),
        default=os.environ.get("NEXUS_DESKTOP_STORAGE_MODE", "ephemeral"),
    )
    parser.add_argument(
        "--desktop-routing-judge",
        choices=("table-only", "gateway-systemone"),
        default=os.environ.get("NEXUS_DESKTOP_ROUTING_JUDGE", "table-only"),
    )
    parser.add_argument(
        "--desktop-agent-mode",
        dest="desktop_codex_mode",
        choices=("pod", "tab"),
        default=os.environ.get("NEXUS_DESKTOP_CODEX_MODE", "pod"),
    )
    parser.add_argument("--desktop-data-class", default=os.environ.get("NEXUS_DESKTOP_DATA_CLASS", ""))
    parser.add_argument(
        "--desktop-hosted-model-clearance",
        default=os.environ.get("NEXUS_DESKTOP_HOSTED_MODEL_CLEARANCE", ""),
    )
    parser.add_argument(
        "--desktop-data-classes",
        default=os.environ.get("NEXUS_DESKTOP_DATA_CLASSES", "public,normal,confidential"),
    )
    parser.add_argument(
        "--desktop-work-volume-mode",
        choices=("ephemeral", "persistent-per-user"),
        default=os.environ.get("NEXUS_DESKTOP_WORK_VOLUME_MODE", "ephemeral"),
    )
    parser.add_argument("--spiffe-trust-domain", default=os.environ.get("NEXUS_SPIFFE_TRUST_DOMAIN", ""))
    parser.add_argument(
        "--delegated-actor-key-file",
        default=os.environ.get("NEXUS_DELEGATED_ACTOR_KEY_FILE", ""),
    )
    parser.add_argument(
        "--delegated-actor-alg",
        choices=("auto", "HS256", "EdDSA"),
        default=os.environ.get("NEXUS_DELEGATED_ACTOR_ALG", "auto"),
    )
    parser.add_argument("--allowed-git-host", default=os.environ.get("NEXUS_ALLOWED_GIT_HOST", ""))
    args = parser.parse_args(argv)
    return asyncio.run(_run_broker(args))


if __name__ == "__main__":
    raise SystemExit(main())
