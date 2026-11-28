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
import sys
import time
from typing import Any
from urllib.parse import parse_qs, unquote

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
from desktop.wisp_mux import (  # noqa: E402
    WispMuxManager,
    WispMuxSession,
    build_agent_ws_stream_factory,
    build_local_stream_factory,
    compute_handover_seconds,
    serve_wisp_connection,
)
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

DESKTOP_UI_ASSETS: dict[str, tuple[str, str]] = {
    "/assets/desktop.js": ("desktop.js", "application/javascript; charset=utf-8"),
    "/assets/desktop.css": ("desktop.css", "text/css; charset=utf-8"),
}

DESKTOP_STATIC_MIME: dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".wasm": "application/wasm",
    ".json": "application/json; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
    ".bin": "application/octet-stream",
    ".img": "application/octet-stream",
    ".tar": "application/x-tar",
    ".gz": "application/gzip",
    ".zst": "application/zstd",
}

ALLOWED_DESKTOP_STORAGE_MODES: frozenset[str] = frozenset({"ephemeral", "browser-cache"})
ALLOWED_DESKTOP_ROUTING_JUDGES: frozenset[str] = frozenset({"table-only", "gateway-systemone"})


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
        desktop_enabled: bool = False,
        desktop_path: str = "/desktop/",
        desktop_static_dir: Path | None = None,
        desktop_storage_mode: str = "ephemeral",
        desktop_routing_judge: str = "table-only",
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

        self._sessions: dict[str, ManagedSession] = {}
        self._wisp_manager = WispMuxManager()
        self._pending_claims_by_owner: dict[str, int] = {}
        self._pending_claims_total: int = 0
        self._lock = asyncio.Lock()
        self._server: asyncio.AbstractServer | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self.bound_port: int = port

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
                        has_wisp = self._wisp_manager.has_active_for_session(sid) or sess.pending_wisp_connects > 0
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

    async def _teardown_session(self, sess: ManagedSession) -> None:
        clients = list(sess.clients.values())
        sess.clients.clear()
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
            # R2-H2: Bound client close in parallel so a stalled WS peer can never hang teardown.
            if clients:
                await asyncio.gather(*(_close_one(c) for c in clients), return_exceptions=True)
        finally:
            # R2-H2: Always destroy the backend slot/pod even if client teardown fails or is cancelled.
            try:
                await self.backend.destroy_slot(sess.slot)
            except Exception:  # noqa: BLE001
                pass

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

    def _desktop_security_headers(self) -> list[str]:
        return [
            "Cross-Origin-Opener-Policy: same-origin",
            "Cross-Origin-Embedder-Policy: require-corp",
            "Cross-Origin-Resource-Policy: same-origin",
            f"Content-Security-Policy: {DESKTOP_CSP}",
            "X-Frame-Options: DENY",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            "Cache-Control: no-store",
            "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        ]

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
    ) -> None:
        sec_hdrs = self._desktop_security_headers() if desktop_headers else self._security_headers()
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

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, object],
        *,
        extra_headers: list[str] | None = None,
        desktop_headers: bool = False,
    ) -> None:
        reason = {
            200: "OK",
            201: "Created",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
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

            # 1b. Opt-in Hybrid Desktop routes under `<desktop.path>*` (strict COOP/COEP + Desktop CSP + locked Wisp mux).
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
                rendered = index_html.replace("__BASE_PATH__", html.escape(self.base_path, quote=True))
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
            await _reply(
                200,
                {
                    **identity.to_public_dict(),
                    "auth_mode": "dev-login" if self.auth.dev_login else "apps-login",
                    "stream_name": self.stream_name,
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
                req_data = parsed

            raw_title = str(req_data.get("title", "")).strip()
            title = raw_title[:48] if raw_title else ""

            async with self._lock:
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

            try:
                slot, warm_hit, latency_ms = await self.backend.claim_slot(identity.owner_sub_hash, session_id)
            except Exception as exc:  # noqa: BLE001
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
            )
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
            action = parts[1] if len(parts) == 2 else None
            if len(parts) > 2 or not SESSION_ID_RE.fullmatch(session_id):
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
                    prev_slot = sess.slot
                    prev_slot_id = prev_slot.slot_id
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
                        new_slot, warm_hit, reset_ms = await self.backend.reset_slot(
                            prev_slot, identity.owner_sub_hash, sess.session_id
                        )
                    except Exception as exc:  # noqa: BLE001
                        # M3: Reattach clients to previous slot so a failed reset never strands them detached!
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
                    f"./tools/terminal-workbench/nexus-attach "
                    f"--url {shlex.quote(base_url)} --session {shlex.quote(sess.session_id)} "
                    f"--token {shlex.quote(token)}"
                )
                cli_env_cmd = (
                    f"NEXUS_ATTACH_TOKEN={shlex.quote(token)} ./tools/terminal-workbench/nexus-attach "
                    f"--url {shlex.quote(base_url)} --session {shlex.quote(sess.session_id)} "
                    f"--token-env NEXUS_ATTACH_TOKEN"
                )
                await _reply(
                    200,
                    {
                        "session_id": sess.session_id,
                        "token": token,
                        "expires_in": ttl,
                        "ws_path": ws_path,
                        "cli_command": cli_cmd,
                        "cli_env_command": cli_env_cmd,
                    },
                )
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
            if (
                len(sess.clients) + self._wisp_manager.count_for_session(session_id) + sess.pending_wisp_connects
                >= MAX_CLIENTS_PER_SESSION
            ):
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
        if method == "GET" and subpath.startswith("/static/"):
            rel = subpath[len("/static/") :]
            target = self._resolve_desktop_static_file(rel)
            if target is None:
                await self._send_json(writer, 404, {"error": "static asset not found"}, desktop_headers=True)
                return False
            ctype = DESKTOP_STATIC_MIME.get(target.suffix.lower(), "application/octet-stream")
            await self._send_response(
                writer,
                200,
                "OK",
                target.read_bytes(),
                content_type=ctype,
                desktop_headers=True,
            )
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
                if isinstance(self.backend, KubernetesWarmPoolBackend):
                    k8s_backend = self.backend
                    stream_factory = build_agent_ws_stream_factory(
                        lambda channel: k8s_backend.open_desktop_channel(slot, channel)
                    )
                else:
                    stream_factory = build_local_stream_factory(
                        slot.workspace_dir,
                        slot.slot_id,
                        home_dir=slot.home_dir,
                        tmp_dir=slot.tmp_dir,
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

    try:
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
            desktop_enabled=desktop_enabled,
            desktop_path=desktop_path,
            desktop_static_dir=desktop_static_dir,
            desktop_storage_mode=desktop_storage_mode,
            desktop_routing_judge=desktop_routing_judge,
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
    args = parser.parse_args(argv)
    return asyncio.run(_run_broker(args))


if __name__ == "__main__":
    raise SystemExit(main())
