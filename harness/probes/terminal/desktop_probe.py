#!/usr/bin/env python3
# Feature: WS-UX-4e
"""Real-cluster and offline multi-user acceptance probe for Nexus Hybrid Desktop workbenches (SPEC.md §§5.8, 5.10).

Executes six fail-closed end-to-end verification checks covering the complete Hybrid Desktop journey:
  1. `desktop_upfront_connect_portal`: unauthenticated `connect.<domain>` redirects (`302`) to Keycloak upfront login
     (and unauthenticated `/desktop/` + spoofed `X-Forwarded-*` headers redirect `302` to the exact same IdP);
     authenticated Connect Portal HTML contains strictly the caller's authorized Stream card with both
     **Open Desktop** (`/desktop/`) and **Open Terminal** (`/terminal/`) links, strict zero-JS CSP, zero `<script>`
     tags, zero secrets, and zero unauthorized Stream names (`404` on `/kubeconfig/<unauthorized>`).
  2. `desktop_headers_csp_same_origin`: Silent SSO enters `https://<stream>.<appDomain>/desktop/` with zero re-login
     form prompt, receiving `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, strict Desktop CSP
     (`'wasm-unsafe-eval'`, `connect-src 'self'`), RAM-only `Clear-Site-Data` / `no-store` headers and zero OPFS/IDB
     persistence for `storageMode: ephemeral`, same-origin static bundle manifest (`origin_policy: same-origin-only`),
     zero external asset URLs, and `404` path-traversal defense.
  3. `desktop_capability_fallback`: verifies browser capability check script (`WebAssembly.Suspending` +
     `crossOriginIsolated`) and 1-click **Open Terminal** (`/terminal/`) fallback link plus pre-expiry handover driver.
  4. `desktop_wisp_exec_9p_and_handover`: authenticated locked Wisp v1 mux over `/desktop/ws/wisp/<session_id>`
     enforces CSWSH `Origin` `403`, refuses raw IPs/IMDS/external hosts/cluster DNS/UDP (`WISP_CLOSE_BLOCKED 0x47`),
     exercises non-root `nexus-exec` (`pod:7682`) + non-root `9p2000.L` `/work` (`pod:5640`, UID `65532`, traversal
     refusal), and performs a live pre-expiry `GET /desktop/api/auth/ping` + dual-socket `HANDOVER` surviving forced
     old-WS close with zero dropped bytes across both open streams.
  5. `desktop_multi_user_isolation`: second authenticated user (`userB`) receives uniform `404` on `userA`'s desktop
     sessions, Wisp connections, Wisp `HANDOVER` hijack attempts, delegated-actor/push-grant endpoints, and persistent
     `/work` PVC wipe endpoint; verifies Reset VM preserves `work-<owner-sub-hash>` PVC while unconfirmed wipe fails
     closed (`400`) and optional read-only K8s PVC inspection confirms per-user ownership labels.
  6. `desktop_downstream_identity_and_gateway`: verifies client `GIT_AUTHOR_*` override refusal (`400`), sanitized
     per-user Git identity derivation, human-confirmed short-lived host-pinned Git push grants (refusing unconfirmed
     requests, `human: true` JWTs, foreign hosts, and raw IPs; zero files written to disk by `git-credential-nexus`),
     signed `X-Nexus-Delegated-Actor` (`human: false`, opaque `sub_hash`, Stream SPIFFE `act`, zero PII), and zero-key
     Responses API relay + token usage metering via `core.gateway` (plus fail-safe `gateway-systemone` -> `"pod"`
     degradation when SystemOne is absent/unreachable).
"""

from __future__ import annotations

import base64
import html
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping
from urllib.parse import urlencode, urljoin, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
GIT_CREDENTIAL_HELPER_PATH = WORKBENCH_DIR / "desktop" / "git-credential-nexus"

if str(WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(WORKBENCH_DIR))

from desktop.delegated_actor import (  # noqa: E402
    DELEGATED_ACTOR_HEADER,
    FORBIDDEN_PII_KEYS,
    DelegatedActorVerifier,
    verify_delegated_actor,
)
from desktop.exec_9p import (  # noqa: E402
    EXEC_EXIT,
    EXEC_START,
    EXEC_STDERR,
    EXEC_STDIN,
    EXEC_STDIN_EOF,
    EXEC_STDOUT,
    LINUX_EPERM,
    ExecFrameDecoder,
    NineP2000LClient,
    NinePError,
    NinePFrameDecoder,
    P9_DOTL_RDONLY,
    P9_DOTL_RDWR,
    P9_DOTL_TRUNC,
    P9_GETATTR_BASIC,
    P9_RGETATTR,
    P9_TGETATTR,
    P9_VERSION,
    encode_exec_frame,
)
from desktop.gateway_bridge import query_systemone_judge  # noqa: E402
from desktop.wisp_mux import (  # noqa: E402
    WISP_CLOSE_BLOCKED,
    WISP_PKT_CLOSE,
    WISP_PKT_CONTINUE,
    WISP_PKT_DATA,
    WISP_PKT_HANDOVER,
    WISP_STREAM_TCP,
    WISP_STREAM_UDP,
    decode_wisp_packet,
    encode_wisp_connect,
    encode_wisp_data,
    encode_wisp_packet,
)
from ws_protocol import OP_BINARY, OP_TEXT, SyncWebSocketClient, WebSocketClosed  # noqa: E402

from .probe import (  # noqa: E402
    OWNER_HASH_RE,
    PROBE_SCHEMA,
    ProbeCheckResult,
    ProbeReport,
    TerminalProbeConfig,
    UserCredentialSpec,
    _HostCookieJar,
    _HttpClient,
    _extract_login_form_action,
    _first_header,
    _parse_terminal_url,
    _require_https_if_tls,
    _resolve_oidc_redirect_target,
    _strip_url_query,
    _ws_expect_rejected,
    authenticate_via_oidc,
    validate_probe_config,
)

SCRIPT_TAG_RE = re.compile(r"<\s*script\b", re.IGNORECASE)
INLINE_HANDLER_RE = re.compile(r"\bon[a-z]{2,20}\s*=", re.IGNORECASE)
ATTR_URL_RE = re.compile(
    r"""(?<![\w-])(?:src|href|action)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
CSS_URL_RE = re.compile(r"""url\(\s*['"]?([^)'"\s]+)['"]?\s*\)""", re.IGNORECASE)
ANCHOR_RE = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.IGNORECASE | re.DOTALL)
HREF_ATTR_RE = re.compile(r"""(?<![\w-])href\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""", re.IGNORECASE)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ARTICLE_STREAM_RE_TPL = r'<article\b[^>]*\bdata-stream\s*=\s*["\']{stream}["\'][^>]*>(.*?)</article>'
SECRET_MARKERS = (
    "PRIVATE KEY-----",
    "client_secret",
    "access_token",
    "id_token",
    "__Host-ws_connect",
    "KEYCLOAK_IDENTITY",
)


PASSWORD_INPUT_RE = re.compile(r"""<\s*input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password\b)""", re.IGNORECASE)


def _normalize_origin_from_url(raw_url: str) -> str:
    parts = urlsplit(raw_url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    default_port = 443 if scheme == "https" else 80
    port = parts.port or default_port
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}" if port == default_port else f"{scheme}://{host_fmt}:{port}"


def _validate_ed25519_spki_pem(pem_bytes: bytes) -> None:
    """Validates RFC 8410 Ed25519 SubjectPublicKeyInfo PEM fail-closed (rejecting RSA/ECDSA/malformed keys)."""
    text = pem_bytes.decode("ascii", errors="strict")
    m = re.search(
        r"-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----",
        text,
    )
    if not m:
        raise ValueError("delegatedActorPublicKeyFile must contain a PEM PUBLIC KEY block")
    try:
        der = base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=True)
    except Exception as exc:
        raise ValueError("delegatedActorPublicKeyFile contains invalid base64 PEM data") from exc
    if len(der) != len(ED25519_SPKI_PREFIX) + 32 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("delegatedActorPublicKeyFile must contain an Ed25519 public key")


def _build_ed25519_verifier_from_pem(pub_pem_path: Path) -> Any:
    """Loads an Ed25519 PEM public key via `cryptography` (or stdlib OpenSSL 3+ CLI fallback).

    Rejects non-Ed25519 PEM keys (e.g. RSA/ECDSA) fail-closed and raises a clear diagnostic if the
    host `openssl` CLI does not support OpenSSL 3+ `pkeyutl -rawin`.
    """
    pem_bytes = pub_pem_path.read_bytes()
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import (  # type: ignore[import-not-found]
            load_pem_public_key,
        )

        pub_key = load_pem_public_key(pem_bytes)
        if not isinstance(pub_key, Ed25519PublicKey):
            raise ValueError(
                f"delegatedActorPublicKeyFile must contain an Ed25519 public key (got {type(pub_key).__name__})"
            )
        return pub_key
    except ImportError:
        pass

    _validate_ed25519_spki_pem(pem_bytes)
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("Ed25519 public key verification requires Python cryptography or OpenSSL 3+ CLI")

    def _verify_with_openssl(sig: bytes, signing_input: bytes) -> bool:
        with tempfile.TemporaryDirectory(prefix="nexus-ed25519-verify-") as td:
            p = Path(td)
            msg_f = p / "msg.bin"
            sig_f = p / "sig.bin"
            msg_f.write_bytes(signing_input)
            sig_f.write_bytes(sig)
            proc = subprocess.run(
                [
                    openssl,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_pem_path),
                    "-rawin",
                    "-in",
                    str(msg_f),
                    "-sigfile",
                    str(sig_f),
                ],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if proc.returncode == 0:
                return True
            err_low = (proc.stderr or "").lower()
            if "unknown option" in err_low or "-rawin" in err_low or "usage:" in err_low:
                raise RuntimeError(
                    "Ed25519 verification CLI fallback requires OpenSSL 3+ supporting `pkeyutl -rawin` "
                    "(or install Python `cryptography`)"
                )
            if "unable to load" in err_low or "not a public key" in err_low or "unsupported" in err_low:
                raise ValueError(f"invalid or non-Ed25519 public key PEM: {pub_pem_path.name}")
            return False

    return _verify_with_openssl


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    pad = "=" * ((4 - (len(segment) % 4)) % 4)
    raw = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError("expected JSON object in JWS segment")
    return parsed


def _make_fake_human_true_jwt() -> str:
    """Synthesizes an unsigned dummy JWT carrying `human: true` to test fail-closed refusal (zero secrets)."""
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    body = (
        base64.urlsafe_b64encode(b'{"sub":"synthetic-human","human":true,"aud":"kernel-api"}')
        .decode("ascii")
        .rstrip("=")
    )
    sig = base64.urlsafe_b64encode(b"synthetic-signature-bytes").decode("ascii").rstrip("=")
    return f"{hdr}.{body}.{sig}"


def _kubectl_list_work_pvcs(cfg: TerminalProbeConfig) -> list[dict[str, Any]]:
    cmd = ["kubectl"]
    if cfg.kubeconfig:
        cmd.extend(["--kubeconfig", cfg.kubeconfig])
    cmd.extend(
        [
            "get",
            "pvc",
            "-n",
            cfg.terminal_namespace,
            "-l",
            "component=terminal-work-volume",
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
        raise RuntimeError(f"kubectl get pvc failed ({proc.returncode}): {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    items = data.get("items") or []
    return [p for p in items if isinstance(p, dict)]


class _SyncWispClient:
    """Synchronous Wisp v1 multiplexer client with locked allowlist, exec, 9p2000.L, and dual-socket HANDOVER."""

    def __init__(self, ws: SyncWebSocketClient, *, timeout: float = 10.0) -> None:
        self.ws = ws
        self.timeout = timeout
        self.conn_id: str = ""
        self.epoch: int = 0
        self.handover_at_seconds: int = 0
        self.stream_data: dict[int, bytearray] = {}
        self.stream_closed: dict[int, int] = {}
        self.stream_continued: set[int] = set()
        self.controls: list[dict[str, Any]] = []
        self._wait_initial_ready()

    def close(self, code: int = 1000, reason: str = "") -> None:
        try:
            self.ws.close(code, reason)
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _ws_has_pending(ws: SyncWebSocketClient) -> bool:
        if ws.closed:
            return False
        if ws.has_buffered_data():
            return True
        pending_fn = getattr(ws.sock, "pending", None)
        if callable(pending_fn):
            try:
                if int(pending_fn()) > 0:
                    return True
            except OSError:
                return False
        return False

    def _wait_readable(self, ws: SyncWebSocketClient, max_wait: float) -> bool:
        """Waits for socket/TLS readability BEFORE calling `ws.recv()` so partial frames are never interrupted."""
        if ws.closed:
            return False
        if self._ws_has_pending(ws):
            return True
        if max_wait <= 0:
            return False
        try:
            rlist, _, _ = select.select([ws.fileno()], [], [], max_wait)
            return bool(rlist)
        except (OSError, ValueError):
            return False

    def _ingest_ws_msg(self, msg: Any) -> dict[str, Any] | None:
        if msg.opcode == OP_TEXT:
            ctrl = json.loads(msg.text)
            if isinstance(ctrl, dict):
                self.controls.append(ctrl)
                if ctrl.get("type") == "wisp_ready" and ctrl.get("conn_id"):
                    self.conn_id = str(ctrl["conn_id"])
                    self.epoch = int(ctrl.get("epoch", 1))
                    self.handover_at_seconds = int(ctrl.get("handover_at_seconds", 0))
                return ctrl
            return None
        if msg.opcode == OP_BINARY:
            ptype, sid, payload = decode_wisp_packet(msg.payload)
            if ptype == WISP_PKT_DATA:
                self.stream_data.setdefault(sid, bytearray()).extend(payload)
            elif ptype == WISP_PKT_CONTINUE:
                self.stream_continued.add(sid)
            elif ptype == WISP_PKT_CLOSE:
                self.stream_closed[sid] = payload[0] if payload else 0
        return None

    def _pump_once(self, wait_limit: float) -> bool:
        if not self._wait_readable(self.ws, wait_limit):
            return False
        # Once readable, read the complete RFC 6455 frame with full timeout to avoid mid-frame desync on WAN/TLS.
        msg = self.ws.recv(timeout=max(5.0, self.timeout))
        self._ingest_ws_msg(msg)
        return True

    def _wait_initial_ready(self) -> None:
        deadline = time.monotonic() + self.timeout
        while (not self.conn_id or 0 not in self.stream_continued) and time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            self._pump_once(rem)
        if not self.conn_id:
            raise AssertionError("did not receive wisp_ready with conn_id on Wisp connect")

    def connect_stream(
        self,
        stream_id: int,
        hostname: str,
        port: int,
        *,
        stream_type: int = WISP_STREAM_TCP,
    ) -> str:
        self.ws.send_binary(encode_wisp_connect(stream_id, hostname, port, stream_type=stream_type))
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if stream_id in self.stream_continued:
                return "open"
            if stream_id in self.stream_closed:
                return f"closed:{self.stream_closed[stream_id]}"
            rem = max(0.01, deadline - time.monotonic())
            self._pump_once(rem)
        raise AssertionError(f"timed out waiting for Wisp CONNECT response for stream {stream_id} ({hostname}:{port})")

    def send_stream_data(self, stream_id: int, data: bytes) -> None:
        self.ws.send_binary(encode_wisp_data(stream_id, data))

    def recv_9p_packet(self, stream_id: int) -> bytes:
        decoder = NinePFrameDecoder()
        buf = self.stream_data.setdefault(stream_id, bytearray())
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if buf:
                pkts = decoder.feed(bytes(buf))
                buf.clear()
                if pkts:
                    if len(pkts) > 1:
                        buf.extend(b"".join(pkts[1:]))
                    return pkts[0]
            rem = max(0.01, deadline - time.monotonic())
            self._pump_once(rem)
        raise AssertionError(f"timed out waiting for 9p2000.L response on Wisp stream {stream_id}")

    def make_9p_client(self, stream_id: int) -> NineP2000LClient:
        def _exchange(req_pkt: bytes) -> bytes:
            self.send_stream_data(stream_id, req_pkt)
            return self.recv_9p_packet(stream_id)

        return NineP2000LClient(_exchange)

    def recv_exec_frames(self, stream_id: int, decoder: ExecFrameDecoder) -> list[tuple[int, bytes]]:
        buf = self.stream_data.setdefault(stream_id, bytearray())
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if buf:
                frames = decoder.feed(bytes(buf))
                buf.clear()
                if frames:
                    return frames
            rem = max(0.01, deadline - time.monotonic())
            self._pump_once(rem)
        raise AssertionError(f"timed out waiting for nexus-exec frames on Wisp stream {stream_id}")

    def handover_to(
        self,
        new_ws: SyncWebSocketClient,
        *,
        new_epoch: int,
        use_binary: bool = False,
        send_client_fence: bool = True,
    ) -> dict[str, Any]:
        """Executes bidirectional fenced dual-socket HANDOVER (compatible with both unfenced & `#184` fenced mux)."""
        prev_conn = self.conn_id
        old_ws = self.ws
        got_ready = False
        got_cont = False
        deadline = time.monotonic() + self.timeout
        while not (got_ready and got_cont) and time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            if not self._wait_readable(new_ws, rem):
                continue
            msg = new_ws.recv(timeout=max(5.0, self.timeout))
            if msg.opcode == OP_TEXT:
                ctrl = json.loads(msg.text)
                if isinstance(ctrl, dict) and ctrl.get("type") == "wisp_ready" and ctrl.get("awaiting_handover") is True:
                    got_ready = True
            elif msg.opcode == OP_BINARY:
                ptype, sid, _ = decode_wisp_packet(msg.payload)
                if ptype == WISP_PKT_CONTINUE and sid == 0:
                    got_cont = True
        if not got_ready:
            raise AssertionError("handover socket did not advertise awaiting_handover=True")

        # 1. Bidirectional fence: emit `handover_client_fence` on old_ws before sending HANDOVER on new_ws!
        if send_client_fence and not old_ws.closed:
            old_ws.send_text(json.dumps({"type": "handover_client_fence", "epoch": new_epoch}))

        # 2. Send HANDOVER (JSON or binary 0x05 WISP_PKT_HANDOVER) on new_ws.
        if use_binary:
            ho_payload = json.dumps(
                {
                    "prev_conn_id": prev_conn,
                    "epoch": new_epoch,
                    "seq": 1,
                    "client_fence": bool(send_client_fence),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            new_ws.send_binary(encode_wisp_packet(WISP_PKT_HANDOVER, 0, ho_payload))
        else:
            new_ws.send_text(
                json.dumps(
                    {
                        "type": "HANDOVER",
                        "prev_conn_id": prev_conn,
                        "epoch": new_epoch,
                        "client_fence": bool(send_client_fence),
                    }
                )
            )

        # 3. Drain ALL in-flight frames on old_ws until `handover_server_fence` or clean close (4000)
        #    while simultaneously awaiting `handover_ack` on new_ws.
        ack: dict[str, Any] | None = None
        old_retired = old_ws.closed
        server_fence_seen = False
        deadline = time.monotonic() + self.timeout
        while (ack is None or not old_retired) and time.monotonic() < deadline:
            rem = max(0.01, deadline - time.monotonic())
            wait_socks: list[SyncWebSocketClient] = []
            if not old_retired:
                if self._ws_has_pending(old_ws):
                    wait_socks.append(old_ws)
            if ack is None:
                if self._ws_has_pending(new_ws):
                    wait_socks.append(new_ws)
            if not wait_socks:
                fd_map: dict[int, SyncWebSocketClient] = {}
                if not old_retired and not old_ws.closed:
                    fd_map[old_ws.fileno()] = old_ws
                if ack is None and not new_ws.closed:
                    fd_map[new_ws.fileno()] = new_ws
                if not fd_map:
                    break
                rlist, _, _ = select.select(list(fd_map.keys()), [], [], min(0.5, rem))
                wait_socks = [fd_map[fd] for fd in rlist]

            for sock_ws in wait_socks:
                if sock_ws is old_ws and not old_retired:
                    try:
                        msg = old_ws.recv(timeout=max(5.0, self.timeout))
                    except WebSocketClosed as closed_exc:
                        old_retired = True
                        # Reverse proxies (e.g. oauth2-proxy) may deliver TCP FIN (1006) right after upstream 4000 close;
                        # refuse any explicit protocol/auth error code immediately, and verify handover_ack below.
                        if closed_exc.code not in (1000, 4000, 1006) and not server_fence_seen:
                            raise AssertionError(
                                f"old Wisp socket closed abnormally before server fence: code={closed_exc.code}"
                            ) from closed_exc
                        continue
                    ctrl = self._ingest_ws_msg(msg)
                    if isinstance(ctrl, dict) and ctrl.get("type") == "handover_server_fence":
                        server_fence_seen = True
                        old_retired = True
                elif sock_ws is new_ws and ack is None:
                    msg = new_ws.recv(timeout=max(5.0, self.timeout))
                    ctrl = self._ingest_ws_msg(msg)
                    if isinstance(ctrl, dict) and ctrl.get("type") == "handover_ack":
                        ack = ctrl

        if ack is None:
            raise AssertionError("did not receive handover_ack on new Wisp socket")
        if ack.get("prev_conn_id") != prev_conn:
            raise AssertionError(
                f"handover_ack prev_conn_id mismatch: got {ack.get('prev_conn_id')!r}, expected {prev_conn!r}"
            )
        if int(ack.get("epoch", -1)) != new_epoch:
            raise AssertionError(f"handover_ack epoch mismatch: got {ack.get('epoch')!r}, expected {new_epoch}")
        if send_client_fence and not server_fence_seen:
            raise AssertionError("did not receive handover_server_fence on previous Wisp socket during HANDOVER")
        if not old_retired:
            raise AssertionError("previous Wisp socket did not retire (server fence or clean close) during HANDOVER")
        if not old_ws.closed:
            old_ws.close(4000, "handover complete")
        self.ws = new_ws
        self.conn_id = str(ack["conn_id"])
        self.epoch = int(ack["epoch"])
        return {**ack, "_server_fence_seen": server_fence_seen}


def _authenticate_connect_portal(
    client: _HttpClient,
    *,
    connect_url: str,
    user: UserCredentialSpec,
    expected_idp_target: tuple[str, str, str] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[_HostCookieJar, int, dict[str, list[str]], bytes]:
    """Authenticates a user once against `connect.<domain>` via upfront Keycloak login, keeping IdP SSO cookies."""
    _scheme, host, _port, origin, base_path, use_tls = _parse_terminal_url(connect_url)
    target_root = f"{origin}{base_path or '/'}"
    jar = _HostCookieJar()

    raw_cookie = user.resolve_cookie(env)
    if raw_cookie:
        jar.set_raw_cookie_header(host, raw_cookie)
        st, hdrs, body = client.request(target_root, jar=jar)
        return jar, st, hdrs, body

    password = user.resolve_password(env)
    if not password:
        raise RuntimeError(
            f"missing credentials for {user.username!r}: set env {user.password_env or user.cookie_env}"
        )

    cur_url = target_root
    form_action: str | None = None
    form_page_url = cur_url
    for _hop in range(12):
        status, hdrs, body = client.request(cur_url, jar=jar)
        if status in (301, 302, 303, 307, 308):
            loc = _first_header(hdrs, "location")
            if not loc:
                raise RuntimeError(
                    f"upfront OIDC redirect from {_strip_url_query(cur_url)} missing Location header"
                )
            cur_url = urljoin(cur_url, loc)
            _require_https_if_tls(cur_url, use_tls=use_tls, context="upfront Connect Portal redirect")
            continue
        if status == 200:
            form_action = _extract_login_form_action(body.decode("utf-8", errors="replace"))
            form_page_url = cur_url
            break
        raise RuntimeError(
            f"unexpected HTTP {status} during upfront Connect Portal login at {_strip_url_query(cur_url)}"
        )

    if not form_action:
        raise RuntimeError(f"no upfront OIDC login form found at {_strip_url_query(form_page_url)}")

    post_url = urljoin(form_page_url, form_action)
    _require_https_if_tls(post_url, use_tls=use_tls, context="upfront OIDC form action")
    form_host = (urlsplit(form_page_url).hostname or "").lower()
    post_parts = urlsplit(post_url)
    if (post_parts.hostname or "").lower() != form_host:
        raise RuntimeError(
            f"refused cross-host upfront OIDC form action ({post_parts.hostname!r} != {form_host!r})"
        )
    post_default_port = 443 if post_parts.scheme == "https" else 80
    post_port = post_parts.port or post_default_port
    post_host_fmt = f"[{post_parts.hostname}]" if ":" in (post_parts.hostname or "") else (post_parts.hostname or "")
    post_host_port = post_host_fmt if post_port == post_default_port else f"{post_host_fmt}:{post_port}"
    if expected_idp_target is not None:
        if (post_parts.scheme.lower(), post_host_port.lower()) != (
            expected_idp_target[0].lower(),
            expected_idp_target[1].lower(),
        ):
            raise RuntimeError(
                f"refused upfront OIDC credential POST to {post_parts.scheme}://{post_host_port} "
                f"(expected verified IdP {expected_idp_target[0]}://{expected_idp_target[1]})"
            )
    post_origin = f"{post_parts.scheme}://{post_host_port}"

    form_body = urlencode({"username": user.username, "password": password, "credentialId": ""}).encode("utf-8")
    status, hdrs, _ = client.request(
        post_url,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": post_origin},
        body=form_body,
        jar=jar,
    )
    if status not in (301, 302, 303, 307, 308):
        raise RuntimeError(f"upfront OIDC login submission for {user.username!r} failed with HTTP {status}")

    loc_after_post = _first_header(hdrs, "location")
    if not loc_after_post:
        raise RuntimeError("upfront OIDC login redirect missing Location header")
    next_url = urljoin(post_url, loc_after_post)
    _require_https_if_tls(next_url, use_tls=use_tls, context="upfront OIDC callback redirect")
    last_status, last_hdrs, last_body = status, hdrs, b""
    for _hop in range(12):
        last_status, last_hdrs, last_body = client.request(next_url, jar=jar)
        if last_status in (301, 302, 303, 307, 308):
            loc = _first_header(last_hdrs, "location")
            if not loc:
                raise RuntimeError(
                    f"upfront OIDC callback redirect at {_strip_url_query(next_url)} missing Location header"
                )
            next_url = urljoin(next_url, loc)
            _require_https_if_tls(next_url, use_tls=use_tls, context="upfront OIDC callback hop")
            continue
        break
    return jar, last_status, last_hdrs, last_body


def _enter_desktop_via_silent_sso(
    client: _HttpClient,
    *,
    jar: _HostCookieJar,
    desktop_url: str,
    use_tls: bool,
) -> tuple[int, dict[str, list[str]], bytes, int]:
    """Enters `<desktopUrl>` using an existing Keycloak SSO cookie jar, proving ZERO re-login prompts."""
    expected_origin = _normalize_origin_from_url(desktop_url)
    cur_url = desktop_url
    hops = 0
    for _ in range(12):
        st, hdrs, body = client.request(cur_url, jar=jar)
        if st in (301, 302, 303, 307, 308):
            loc = _first_header(hdrs, "location")
            if not loc:
                raise AssertionError(
                    f"Silent SSO redirect at {_strip_url_query(cur_url)} missing Location header"
                )
            cur_url = urljoin(cur_url, loc)
            _require_https_if_tls(cur_url, use_tls=use_tls, context="Silent SSO redirect")
            hops += 1
            continue
        text = body.decode("utf-8", errors="replace")
        if (
            _extract_login_form_action(text) is not None
            or 'id="kc-form-login"' in text.lower()
            or PASSWORD_INPUT_RE.search(text) is not None
        ):
            raise AssertionError(
                f"Silent SSO unexpectedly prompted for interactive login form at {_strip_url_query(cur_url)}"
            )
        final_origin = _normalize_origin_from_url(cur_url)
        if final_origin != expected_origin:
            raise AssertionError(
                f"Silent SSO landed on unexpected origin {final_origin!r} (expected {expected_origin!r})"
            )
        return st, hdrs, body, hops
    raise AssertionError(f"Silent SSO exceeded 12 redirects targeting {_strip_url_query(desktop_url)}")


def _audit_connect_portal_response(
    *,
    status: int,
    headers: Mapping[str, list[str]],
    body: bytes,
    stream_name: str,
    expected_stream_origin: str,
    desktop_path: str,
    terminal_path: str,
    unauthorized_stream_name: str = "",
    forbidden_secrets: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    if status != 200:
        raise AssertionError(f"authenticated Connect Portal GET / returned HTTP {status}, expected 200")
    csp = _first_header(headers, "content-security-policy")
    if "default-src 'none'" not in csp or "frame-ancestors 'none'" not in csp:
        raise AssertionError(f"Connect Portal CSP missing required directives: {csp!r}")
    if "script-src" in csp.lower():
        raise AssertionError(f"Connect Portal CSP must not permit script-src: {csp!r}")
    if _first_header(headers, "x-frame-options").upper() != "DENY":
        raise AssertionError("Connect Portal missing X-Frame-Options: DENY")
    if _first_header(headers, "x-content-type-options").lower() != "nosniff":
        raise AssertionError("Connect Portal missing X-Content-Type-Options: nosniff")
    if "no-store" not in _first_header(headers, "cache-control").lower():
        raise AssertionError("Connect Portal missing Cache-Control: no-store")

    page = body.decode("utf-8", errors="replace")
    if SCRIPT_TAG_RE.search(page):
        raise AssertionError("Connect Portal HTML must contain ZERO <script> tags")
    if "javascript:" in page.lower():
        raise AssertionError("Connect Portal HTML must contain ZERO javascript: URIs")
    if INLINE_HANDLER_RE.search(page):
        raise AssertionError("Connect Portal HTML must contain ZERO inline JS event handlers")

    for marker in SECRET_MARKERS:
        if marker in page:
            raise AssertionError(f"Connect Portal HTML leaked forbidden secret marker {marker!r}")
    for sec_label, sec_val in forbidden_secrets:
        if sec_val and sec_val in page:
            # Never interpolate the raw credential value into error text or probe JSON evidence!
            raise AssertionError(f"Connect Portal HTML leaked forbidden credential ({sec_label})")

    if unauthorized_stream_name and unauthorized_stream_name in page:
        raise AssertionError(
            f"Connect Portal HTML leaked unauthorized Stream name {unauthorized_stream_name!r}"
        )

    scope_html = page
    if stream_name:
        pat = re.compile(
            ARTICLE_STREAM_RE_TPL.format(stream=re.escape(stream_name)),
            re.IGNORECASE | re.DOTALL,
        )
        m_card = pat.search(page)
        if not m_card:
            raise AssertionError(f"Connect Portal HTML missing authorized Stream card data-stream={stream_name!r}")
        scope_html = m_card.group(0)

    desk_norm = desktop_path.rstrip("/") + "/"
    term_norm = terminal_path.rstrip("/") + "/"
    exp_origin_norm = _normalize_origin_from_url(expected_stream_origin)
    found_desktop_href: str | None = None
    found_terminal_href: str | None = None
    for m_a in ANCHOR_RE.finditer(scope_html):
        attrs_raw, inner = m_a.group(1), m_a.group(2)
        m_href = HREF_ATTR_RE.search(attrs_raw)
        if not m_href:
            continue
        href = html.unescape(m_href.group(1) or m_href.group(2) or m_href.group(3) or "").strip()
        text_clean = re.sub(r"<[^>]+>", " ", inner)
        text_clean = re.sub(r"\s+", " ", text_clean).strip()
        parsed_href = urlsplit(href)
        href_path = parsed_href.path
        href_origin = _normalize_origin_from_url(href) if parsed_href.scheme and parsed_href.hostname else ""
        if "Open Desktop" in text_clean:
            if href_origin != exp_origin_norm:
                raise AssertionError(
                    f"Connect Portal 'Open Desktop' link targeted origin {href_origin!r}, expected {exp_origin_norm!r}"
                )
            if href_path == desk_norm or href_path.endswith(desk_norm):
                found_desktop_href = href
        if "Open Terminal" in text_clean:
            if href_origin != exp_origin_norm:
                raise AssertionError(
                    f"Connect Portal 'Open Terminal' link targeted origin {href_origin!r}, expected {exp_origin_norm!r}"
                )
            if href_path == term_norm or href_path.endswith(term_norm):
                found_terminal_href = href

    if not found_desktop_href:
        raise AssertionError(
            f"Connect Portal Stream card missing 'Open Desktop' link targeting {exp_origin_norm}{desk_norm}"
        )
    if not found_terminal_href:
        raise AssertionError(
            f"Connect Portal Stream card missing 'Open Terminal' link targeting {exp_origin_norm}{term_norm}"
        )
    return {
        "openDesktopHref": found_desktop_href,
        "openTerminalHref": found_terminal_href,
        "zeroJs": True,
        "zeroSecrets": True,
        "unauthorizedAbsent": bool(unauthorized_stream_name),
    }


def _find_external_urls_in_html(page_html: str, allowed_origin: str) -> list[str]:
    allowed_norm = _normalize_origin_from_url(allowed_origin)
    external: list[str] = []

    def _check_url(raw: str) -> None:
        raw_norm = re.sub(r"[\x00-\x1f\x7f]+", "", raw).replace("\\", "/").strip()
        if not raw_norm or raw_norm.startswith("#"):
            return
        raw_low = raw_norm.lower()
        if raw_low.startswith(("data:", "blob:")):
            return
        resolved = urljoin(allowed_norm + "/", raw_norm)
        parts = urlsplit(resolved)
        if not parts.scheme or not parts.hostname:
            external.append(raw)
            return
        try:
            cand_origin = _normalize_origin_from_url(resolved)
        except ValueError:
            external.append(raw)
            return
        if cand_origin != allowed_norm:
            external.append(raw)

    for m in ATTR_URL_RE.finditer(page_html):
        _check_url(html.unescape(m.group(1) or m.group(2) or m.group(3) or "").strip())
    for m in CSS_URL_RE.finditer(page_html):
        _check_url(html.unescape(m.group(1) or "").strip())
    return external


def _p9_getattr_uid_gid(p9: NineP2000LClient, fid: int) -> tuple[int, int]:
    """Queries `Tgetattr` on a 9p2000.L fid and returns `(uid, gid)`."""
    rbody = p9._rpc(P9_TGETATTR, struct.pack("<IQ", fid, P9_GETATTR_BASIC), P9_RGETATTR)
    if len(rbody) < 33:
        raise AssertionError(f"truncated 9p2000.L Rgetattr payload ({len(rbody)} bytes)")
    # Layout: valid(u64) + qid(13 bytes) + mode(u32) + uid(u32) + gid(u32)
    _mode, uid, gid = struct.unpack_from("<III", rbody, 21)
    return int(uid), int(gid)


def _decode_exec_exit(payload: bytes) -> int:
    if len(payload) == 4:
        return int(struct.unpack("!i", payload)[0])
    raise AssertionError(f"unexpected EXEC_EXIT payload length ({len(payload)} bytes)")


def _exec_oneshot(
    wisp: _SyncWispClient,
    stream_id: int,
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    res = wisp.connect_stream(stream_id, "pod", 7682)
    if res != "open":
        raise AssertionError(f"Wisp CONNECT pod:7682 failed for oneshot exec: {res}")
    req: dict[str, Any] = {"argv": argv}
    if env:
        req["env"] = env
    wisp.send_stream_data(stream_id, encode_exec_frame(EXEC_START, json.dumps(req).encode("utf-8")))
    wisp.send_stream_data(stream_id, encode_exec_frame(EXEC_STDIN_EOF, b""))

    dec = ExecFrameDecoder()
    out = bytearray()
    err = bytearray()
    exit_code: int | None = None
    deadline = time.monotonic() + wisp.timeout
    while exit_code is None and time.monotonic() < deadline:
        for ftype, payload in wisp.recv_exec_frames(stream_id, dec):
            if ftype == EXEC_STDOUT:
                out.extend(payload)
            elif ftype == EXEC_STDERR:
                err.extend(payload)
            elif ftype == EXEC_EXIT:
                exit_code = _decode_exec_exit(payload)
    if exit_code is None:
        raise AssertionError(f"timed out waiting for EXEC_EXIT on {argv!r}")
    return exit_code, bytes(out), bytes(err)


def run_desktop_probe(
    cfg: TerminalProbeConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> ProbeReport:
    """Executes all 6 Hybrid Desktop E2E acceptance checks with guaranteed session teardown."""
    errs = validate_probe_config(cfg)
    if errs:
        raise ValueError("invalid desktop probe config: " + "; ".join(errs))

    _t_scheme, _t_host, _t_port, term_origin, term_base_path, _t_tls = _parse_terminal_url(cfg.terminal_url)
    desktop_url_effective = cfg.desktop_url or f"{term_origin}/desktop/"
    _d_scheme, host, port, origin, desk_base_path, use_tls = _parse_terminal_url(desktop_url_effective)
    desk_base_url = f"{origin}{desk_base_path}"
    desk_root_url = f"{desk_base_url}/"
    term_path_slash = (term_base_path or "/terminal").rstrip("/") + "/"
    desk_path_slash = (desk_base_path or "/desktop").rstrip("/") + "/"

    client = _HttpClient(ca_file=cfg.ca_file, timeout=cfg.timeout_seconds)
    src_env = os.environ if env is None else env

    checks: list[ProbeCheckResult] = []
    cleanup_errors: list[str] = []
    created_sessions: list[tuple[_HostCookieJar, str]] = []
    open_wisp_clients: list[_SyncWispClient] = []
    start_all = time.monotonic()

    jar_a: _HostCookieJar | None = None
    jar_b: _HostCookieJar | None = None
    me_a: dict[str, Any] = {}
    me_b: dict[str, Any] = {}
    sess_a: dict[str, Any] = {}
    sess_b: dict[str, Any] = {}
    desktop_html_cache: str = ""
    desktop_headers_cache: dict[str, list[str]] = {}
    desktop_config_cache: dict[str, Any] = {}
    idp_target_global: tuple[str, str, str] | None = None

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

    def _record_if_created(jar: _HostCookieJar, status: int, raw: bytes) -> None:
        if status == 201:
            try:
                doc = json.loads(raw.decode("utf-8"))
                if isinstance(doc, dict) and doc.get("session_id"):
                    created_sessions.append((jar, str(doc["session_id"])))
            except Exception:  # noqa: BLE001
                pass

    def _open_wisp_ws(jar: _HostCookieJar, path_and_query: str) -> SyncWebSocketClient:
        return SyncWebSocketClient.connect(
            host,
            port,
            path_and_query,
            use_tls=use_tls,
            headers={"Cookie": jar.header_for(host), "Origin": origin},
            timeout=cfg.timeout_seconds,
            ca_file=cfg.ca_file,
        )

    def _create_desktop_session(jar: _HostCookieJar, title: str) -> dict[str, Any]:
        deadline = time.monotonic() + cfg.pool_replenish_timeout_seconds
        last_st = 0
        last_raw = b""
        while True:
            st, _, raw = client.request(
                f"{desk_base_url}/api/sessions",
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
                    f"POST {desk_base_url}/api/sessions ({title}) returned HTTP {last_st}: {last_raw[:200]!r}"
                )
            time.sleep(0.15)

    try:
        # ------------------------------------------------------------------
        # Check 1: Upfront Connect Portal login & authorized Stream card
        # ------------------------------------------------------------------
        def _check_1() -> dict[str, Any]:
            nonlocal jar_a, idp_target_global
            desk_idp = _resolve_oidc_redirect_target(
                client,
                desk_root_url,
                origin=origin,
                use_tls=use_tls,
                label="unauthenticated GET /desktop/",
            )
            idp_target_global = desk_idp
            ping_idp = _resolve_oidc_redirect_target(
                client,
                f"{desk_base_url}/api/auth/ping",
                origin=origin,
                use_tls=use_tls,
                label="unauthenticated GET /desktop/api/auth/ping",
            )
            if ping_idp != desk_idp:
                raise AssertionError(f"/desktop/api/auth/ping redirected to {ping_idp!r} != {desk_idp!r}")

            spoof_hdrs = {
                "X-Forwarded-Uri": f"{term_base_path}/ws/attach/tui-deadbeef0001",
                "X-Original-URL": f"{term_base_path}/ws/attach/tui-deadbeef0001",
                "X-Forwarded-User": "spoofed-unauth-admin",
                "X-Forwarded-Preferred-Username": "spoofed-admin",
                "X-Forwarded-Groups": "/spoofed/stream/admin",
            }
            spoof_idp = _resolve_oidc_redirect_target(
                client,
                f"{desk_base_url}/api/sessions",
                origin=origin,
                use_tls=use_tls,
                headers=spoof_hdrs,
                label="spoofed X-Forwarded-* GET /desktop/api/sessions",
            )
            if spoof_idp != desk_idp:
                raise AssertionError(f"spoofed /desktop/api/sessions redirected to {spoof_idp!r} != {desk_idp!r}")

            if not cfg.connect_url:
                if not cfg.allow_skip_connect_portal:
                    raise AssertionError(
                        "connectUrl is required for upfront Connect Portal verification (or set allowSkipConnectPortal: true)"
                    )
                return {
                    "connectPortalChecked": False,
                    "desktopUnauthIdpHost": desk_idp[1],
                    "spoofDesktopApiStatus": 302,
                }

            _cs, _ch, _cp, connect_origin, _cbp, c_tls = _parse_terminal_url(cfg.connect_url)
            connect_root = f"{connect_origin}{_cbp or '/'}"
            connect_idp = _resolve_oidc_redirect_target(
                client,
                connect_root,
                origin=connect_origin,
                use_tls=c_tls,
                label="unauthenticated GET connect.<domain>",
            )
            if connect_idp != desk_idp:
                raise AssertionError(
                    f"connect.<domain> IdP {connect_idp!r} differs from Stream apps-login IdP {desk_idp!r}"
                )

            jar_a, st_portal, hdrs_portal, body_portal = _authenticate_connect_portal(
                client,
                connect_url=cfg.connect_url,
                user=cfg.user_a,
                expected_idp_target=connect_idp,
                env=src_env,
            )
            pw_a = cfg.user_a.resolve_password(src_env)
            audit = _audit_connect_portal_response(
                status=st_portal,
                headers=hdrs_portal,
                body=body_portal,
                stream_name=cfg.stream_name,
                expected_stream_origin=origin,
                desktop_path=desk_path_slash,
                terminal_path=term_path_slash,
                unauthorized_stream_name=cfg.unauthorized_stream_name,
                forbidden_secrets=(("userA password", pw_a),) if pw_a else (),
            )

            unauth_kc_status: int | None = None
            if cfg.unauthorized_stream_name:
                st_kc, _, _ = client.request(
                    f"{connect_origin}/kubeconfig/{cfg.unauthorized_stream_name}",
                    jar=jar_a,
                )
                if st_kc != 404:
                    raise AssertionError(
                        f"GET /kubeconfig/{cfg.unauthorized_stream_name} returned HTTP {st_kc}, expected uniform 404"
                    )
                unauth_kc_status = st_kc

            return {
                "connectPortalChecked": True,
                "idpHost": connect_idp[1],
                "unauthConnectStatus": 302,
                "spoofDesktopApiStatus": 302,
                "unauthorizedKubeconfigStatus": unauth_kc_status,
                **audit,
            }

        ok_portal = _run_step("desktop_upfront_connect_portal", _check_1)

        # ------------------------------------------------------------------
        # Check 2: Silent SSO into `/desktop/`, COOP/COEP/CORP, CSP, zero external URLs
        # ------------------------------------------------------------------
        def _check_2() -> dict[str, Any]:
            nonlocal jar_a, me_a, desktop_html_cache, desktop_headers_cache, desktop_config_cache
            if cfg.connect_url and not ok_portal:
                raise RuntimeError("skipped because desktop_upfront_connect_portal failed")
            silent_sso_used = False
            sso_hops = 0
            if cfg.connect_url and jar_a is not None and not cfg.user_a.resolve_cookie(src_env):
                st_d, hdrs_d, body_d, sso_hops = _enter_desktop_via_silent_sso(
                    client,
                    jar=jar_a,
                    desktop_url=desk_root_url,
                    use_tls=use_tls,
                )
                silent_sso_used = True
                if st_d != 200:
                    raise AssertionError(f"Silent SSO GET {desk_root_url} returned HTTP {st_d}, expected 200")
            else:
                jar_a, me_a = authenticate_via_oidc(
                    client,
                    terminal_url=desk_root_url,
                    origin=origin,
                    user=cfg.user_a,
                    env=src_env,
                )
                st_d, hdrs_d, body_d = client.request(desk_root_url, jar=jar_a)
                if st_d != 200:
                    raise AssertionError(f"authenticated GET {desk_root_url} returned HTTP {st_d}, expected 200")

            # Fetch `/desktop/api/me` to confirm verified identity + owner_sub_hash.
            st_me, _, raw_me = client.request(f"{desk_base_url}/api/me", jar=jar_a)
            if st_me != 200:
                raise AssertionError(f"GET {desk_base_url}/api/me returned HTTP {st_me}, expected 200")
            me_a = json.loads(raw_me.decode("utf-8"))
            hash_a = str(me_a.get("owner_sub_hash") or "")
            if not OWNER_HASH_RE.fullmatch(hash_a):
                raise AssertionError(f"invalid userA owner_sub_hash: {hash_a!r}")

            desktop_headers_cache = hdrs_d
            desktop_html_cache = body_d.decode("utf-8", errors="replace")

            # Verify COOP, COEP, CORP, strict Desktop CSP, and security headers.
            if _first_header(hdrs_d, "cross-origin-opener-policy").lower() != "same-origin":
                raise AssertionError(
                    f"missing COOP: same-origin (got {_first_header(hdrs_d, 'cross-origin-opener-policy')!r})"
                )
            if _first_header(hdrs_d, "cross-origin-embedder-policy").lower() != "require-corp":
                raise AssertionError(
                    f"missing COEP: require-corp (got {_first_header(hdrs_d, 'cross-origin-embedder-policy')!r})"
                )
            if _first_header(hdrs_d, "cross-origin-resource-policy").lower() != "same-origin":
                raise AssertionError(
                    f"missing CORP: same-origin (got {_first_header(hdrs_d, 'cross-origin-resource-policy')!r})"
                )
            csp = _first_header(hdrs_d, "content-security-policy")
            for required_dir in (
                "default-src 'none'",
                "script-src 'self' 'wasm-unsafe-eval'",
                "connect-src 'self'",
                "base-uri 'none'",
                "frame-ancestors 'none'",
            ):
                if required_dir not in csp:
                    raise AssertionError(f"Desktop CSP missing {required_dir!r}: {csp!r}")
            if "http://" in csp.lower() or "https://" in csp.lower():
                raise AssertionError(f"Desktop CSP must not whitelist external origins: {csp!r}")
            if _first_header(hdrs_d, "x-frame-options").upper() != "DENY":
                raise AssertionError("Desktop response missing X-Frame-Options: DENY")
            if _first_header(hdrs_d, "x-content-type-options").lower() != "nosniff":
                raise AssertionError("Desktop response missing X-Content-Type-Options: nosniff")

            ram_only_verified = False
            if cfg.expected_storage_mode == "ephemeral":
                if _first_header(hdrs_d, "x-nexus-desktop-storage-mode").lower() != "ephemeral":
                    raise AssertionError("expected X-Nexus-Desktop-Storage-Mode: ephemeral")
                if _first_header(hdrs_d, "x-nexus-desktop-ram-only").lower() != "true":
                    raise AssertionError("expected X-Nexus-Desktop-Ram-Only: true for ephemeral mode")
                if "no-store" not in _first_header(hdrs_d, "cache-control").lower():
                    raise AssertionError("expected Cache-Control: no-store for ephemeral mode")
                csd = _first_header(hdrs_d, "clear-site-data").lower()
                if '"storage"' not in csd or '"cache"' not in csd:
                    raise AssertionError(f"expected Clear-Site-Data storage/cache headers, got {csd!r}")
                ram_only_verified = True

            # Verify `/desktop/api/desktop/config` matches declared contract.
            st_cfg, _, raw_cfg = client.request(f"{desk_base_url}/api/desktop/config", jar=jar_a)
            if st_cfg != 200:
                raise AssertionError(f"GET {desk_base_url}/api/desktop/config returned HTTP {st_cfg}")
            dcfg = json.loads(raw_cfg.decode("utf-8"))
            desktop_config_cache = dcfg if isinstance(dcfg, dict) else {}
            if dcfg.get("storageMode") != cfg.expected_storage_mode:
                raise AssertionError(
                    f"desktop config storageMode={dcfg.get('storageMode')!r} != {cfg.expected_storage_mode!r}"
                )
            if dcfg.get("codexMode") != cfg.expected_codex_mode:
                raise AssertionError(
                    f"desktop config codexMode={dcfg.get('codexMode')!r} != {cfg.expected_codex_mode!r}"
                )
            if dcfg.get("routingJudge") != cfg.expected_routing_judge:
                raise AssertionError(
                    f"desktop config routingJudge={dcfg.get('routingJudge')!r} != {cfg.expected_routing_judge!r}"
                )
            if dcfg.get("workVolumeMode") != cfg.expected_work_volume_mode:
                raise AssertionError(
                    f"desktop config workVolumeMode={dcfg.get('workVolumeMode')!r} != {cfg.expected_work_volume_mode!r}"
                )
            if cfg.expected_storage_mode == "ephemeral":
                pers = dcfg.get("persistence") or {}
                if dcfg.get("ramOnly") is not True or pers.get("opfs") is not False or pers.get("indexedDb") is not False:
                    raise AssertionError(f"ephemeral desktop config must disable OPFS/IndexedDB: {dcfg}")

            # Verify ZERO external asset URLs in HTML and same-origin static bundle manifest + traversal refusal.
            ext_urls = _find_external_urls_in_html(desktop_html_cache, origin)
            if ext_urls:
                raise AssertionError(f"Desktop HTML references external asset URL(s): {ext_urls}")

            st_man, hdrs_man, raw_man = client.request(f"{desk_base_url}/static/manifest.json", jar=jar_a)
            if st_man != 200:
                raise AssertionError(f"GET {desk_base_url}/static/manifest.json returned HTTP {st_man}")
            if _first_header(hdrs_man, "cross-origin-resource-policy").lower() != "same-origin":
                raise AssertionError("static manifest missing CORP: same-origin")
            manifest = json.loads(raw_man.decode("utf-8"))
            if manifest.get("origin_policy") != "same-origin-only":
                raise AssertionError(f"manifest origin_policy != same-origin-only: {manifest}")

            verified_assets: list[str] = []
            for item in manifest.get("assets") or []:
                rel = str(item.get("path") or "").strip()
                if not rel or rel.startswith(("http://", "https://", "/")) or ".." in rel.split("/"):
                    raise AssertionError(f"unsafe or external static manifest asset path: {rel!r}")
                st_a, hdrs_a, _ = client.request(f"{desk_base_url}/static/{rel}", jar=jar_a)
                if st_a != 200:
                    raise AssertionError(f"same-origin static asset /static/{rel} returned HTTP {st_a}")
                if _first_header(hdrs_a, "cross-origin-resource-policy").lower() != "same-origin":
                    raise AssertionError(f"static asset /static/{rel} missing CORP: same-origin")
                verified_assets.append(rel)

            st_trav, _, _ = client.request(f"{desk_base_url}/static/..%2Fbroker.py", jar=jar_a)
            if st_trav != 404:
                raise AssertionError(f"static path traversal expected HTTP 404, got {st_trav}")

            return {
                "silentSsoVerified": silent_sso_used,
                "silentSsoRedirectHops": sso_hops,
                "userAOwnerHash": hash_a,
                "coop": "same-origin",
                "coep": "require-corp",
                "corp": "same-origin",
                "ramOnlyVerified": ram_only_verified,
                "sameOriginStaticAssets": verified_assets,
                "traversalStatus": st_trav,
                "zeroExternalAssetUrls": True,
            }

        ok_headers = _run_step("desktop_headers_csp_same_origin", _check_2)

        # ------------------------------------------------------------------
        # Check 3: Browser capability check script + 1-click `/terminal/` fallback
        # ------------------------------------------------------------------
        def _check_3() -> dict[str, Any]:
            if not ok_headers or jar_a is None:
                raise RuntimeError("skipped because desktop_headers_csp_same_origin failed")
            if 'id="fallback-banner"' not in desktop_html_cache:
                raise AssertionError("Desktop HTML missing browser capability fallback banner (#fallback-banner)")
            if "WebAssembly.Suspending" not in desktop_html_cache:
                raise AssertionError("Desktop HTML missing WebAssembly.Suspending capability fallback notice")
            if f'href="{term_path_slash}"' not in desktop_html_cache:
                raise AssertionError(
                    f"Desktop HTML missing 1-click terminal fallback link href={term_path_slash!r}"
                )
            if "Open Terminal" not in desktop_html_cache:
                raise AssertionError("Desktop HTML missing 'Open Terminal' fallback CTA label")

            expected_js_src = f"{desk_base_path}/assets/desktop.js"
            if expected_js_src not in desktop_html_cache:
                raise AssertionError(f"Desktop HTML missing same-origin capability script {expected_js_src!r}")

            st_js, hdrs_js, raw_js = client.request(f"{desk_base_url}/assets/desktop.js", jar=jar_a)
            if st_js != 200:
                raise AssertionError(f"GET {desk_base_url}/assets/desktop.js returned HTTP {st_js}")
            if _first_header(hdrs_js, "cross-origin-embedder-policy").lower() != "require-corp":
                raise AssertionError("desktop.js missing COEP: require-corp")
            js_text = raw_js.decode("utf-8", errors="replace")
            for required_sym in ("WebAssembly.Suspending", "crossOriginIsolated", "/api/auth/ping", "HANDOVER"):
                if required_sym not in js_text:
                    raise AssertionError(f"desktop.js missing required capability/handover symbol {required_sym!r}")

            st_css, hdrs_css, _ = client.request(f"{desk_base_url}/assets/desktop.css", jar=jar_a)
            if st_css != 200:
                raise AssertionError(f"GET {desk_base_url}/assets/desktop.css returned HTTP {st_css}")
            if _first_header(hdrs_css, "cross-origin-resource-policy").lower() != "same-origin":
                raise AssertionError("desktop.css missing CORP: same-origin")

            return {
                "fallbackBannerPresent": True,
                "terminalFallbackHref": term_path_slash,
                "desktopJsVerified": True,
                "desktopCssVerified": True,
            }

        _run_step("desktop_capability_fallback", _check_3)

        # ------------------------------------------------------------------
        # Check 4: Locked Wisp mux (exec + 9p2000.L + blocked targets) & live 13m HANDOVER
        # ------------------------------------------------------------------
        def _check_4() -> dict[str, Any]:
            nonlocal sess_a
            if not ok_headers or jar_a is None:
                raise RuntimeError("skipped because desktop_headers_csp_same_origin failed")
            hash_a = str(me_a["owner_sub_hash"])

            # CSWSH / CSRF Origin enforcement on Desktop session creation.
            st_no_orig, _, raw_no_orig = client.request(
                f"{desk_base_url}/api/sessions",
                method="POST",
                body={"title": "cswsh-no-origin"},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_no_orig, raw_no_orig)
            if st_no_orig != 403:
                raise AssertionError(f"POST /desktop/api/sessions without Origin returned HTTP {st_no_orig}, expected 403")

            st_bad_orig, _, raw_bad_orig = client.request(
                f"{desk_base_url}/api/sessions",
                method="POST",
                headers={"Origin": "https://attacker.example.invalid"},
                body={"title": "cswsh-bad-origin"},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_bad_orig, raw_bad_orig)
            if st_bad_orig != 403:
                raise AssertionError(
                    f"POST /desktop/api/sessions with mismatched Origin returned HTTP {st_bad_orig}, expected 403"
                )

            sess_a = _create_desktop_session(jar_a, "desktop-probe-a")
            sid_a = str(sess_a["session_id"])

            # CSWSH Origin enforcement on Wisp WebSocket upgrade.
            ws_no_orig_status = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{desk_base_path}/ws/wisp/{sid_a}?epoch=1",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_a.header_for(host)},
                expected_statuses={403},
                timeout=cfg.timeout_seconds,
                label="Wisp WS without Origin",
            )
            ws_bad_orig_status = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{desk_base_path}/ws/wisp/{sid_a}?epoch=1",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_a.header_for(host), "Origin": "https://attacker.example.invalid"},
                expected_statuses={403},
                timeout=cfg.timeout_seconds,
                label="Wisp WS with mismatched Origin",
            )

            ws1 = _open_wisp_ws(jar_a, f"{desk_base_path}/ws/wisp/{sid_a}?epoch=1")
            wisp = _SyncWispClient(ws1, timeout=cfg.timeout_seconds)
            open_wisp_clients.append(wisp)
            conn_id_1 = wisp.conn_id

            # 1. Fail-closed Wisp allowlist: raw IP, IMDS, external host, cluster DNS, bad port, UDP -> CLOSE 0x47.
            blocked_targets: list[tuple[int, str, int, int]] = [
                (101, "169.254.169.254", 80, WISP_STREAM_TCP),
                (102, "127.0.0.1", 8080, WISP_STREAM_TCP),
                (103, "example.com", 443, WISP_STREAM_TCP),
                (104, "kubernetes.default.svc", 443, WISP_STREAM_TCP),
                (105, "pod", 22, WISP_STREAM_TCP),
                (106, "pod", 53, WISP_STREAM_UDP),
            ]
            for strm_id, bhost, bport, stype in blocked_targets:
                res = wisp.connect_stream(strm_id, bhost, bport, stream_type=stype)
                if res != f"closed:{WISP_CLOSE_BLOCKED}":
                    raise AssertionError(
                        f"Wisp target {bhost}:{bport} (type={stype}) expected closed:{WISP_CLOSE_BLOCKED}, got {res!r}"
                    )

            # 2. Open BOTH live streams on WS #1 BEFORE handover:
            #    Stream 10 -> `pod:7682` (stateful `nexus-exec` command with active in-flight traffic across handover!)
            #    Stream 20 -> `pod:5640` (non-root `9p2000.L` `/work` mount)
            nonce = secrets.token_hex(6)
            if wisp.connect_stream(10, "pod", 7682) != "open":
                raise AssertionError("failed to open Wisp exec stream pod:7682")
            exec_cmd = (
                'IFS= read -r line1; printf "EXEC_BEFORE:%s\\n" "$line1"; '
                'IFS= read -r line2; printf "EXEC_INFLIGHT:%s\\n" "$line2"; '
                'IFS= read -r line3; printf "EXEC_INFLIGHT2:%s\\n" "$line3"; '
                'IFS= read -r line4; printf "EXEC_AFTER:%s\\n" "$line4"'
            )
            wisp.send_stream_data(
                10,
                encode_exec_frame(EXEC_START, json.dumps({"argv": ["sh", "-c", exec_cmd]}).encode("utf-8")),
            )
            wisp.send_stream_data(10, encode_exec_frame(EXEC_STDIN, f"PRE_{nonce}\n".encode("utf-8")))
            exec_dec = ExecFrameDecoder()
            all_exec_out = bytearray()
            pre_deadline = time.monotonic() + cfg.timeout_seconds
            while f"EXEC_BEFORE:PRE_{nonce}".encode("utf-8") not in all_exec_out and time.monotonic() < pre_deadline:
                for ftype, payload in wisp.recv_exec_frames(10, exec_dec):
                    if ftype == EXEC_STDOUT:
                        all_exec_out.extend(payload)
            if f"EXEC_BEFORE:PRE_{nonce}".encode("utf-8") not in all_exec_out:
                raise AssertionError(f"exec stream did not emit pre-handover output: {bytes(all_exec_out)!r}")

            if wisp.connect_stream(20, "pod", 5640) != "open":
                raise AssertionError("failed to open Wisp 9p2000.L stream pod:5640")
            p9 = wisp.make_9p_client(20)
            _msize, ver = p9.version()
            if ver != P9_VERSION:
                raise AssertionError(f"9p2000.L version negotiation mismatch: {ver!r}")
            p9.attach(1)
            root_uid, root_gid = _p9_getattr_uid_gid(p9, 1)
            if root_uid != 65532 or root_gid != 65532:
                raise AssertionError(
                    f"9p2000.L /work root must report non-root 65532:65532, got {root_uid}:{root_gid}"
                )

            # Verify non-root chown (`Tsetattr` UID=0) fails closed with EPERM.
            chown_blocked = False
            try:
                p9.setattr_uid(1, 0)
            except NinePError as exc:
                if exc.linux_errno != LINUX_EPERM:
                    raise AssertionError(f"expected LINUX_EPERM on 9p chown, got errno={exc.linux_errno}") from exc
                chown_blocked = True
            if not chown_blocked:
                raise AssertionError("9p2000.L failed to reject UID=0 setattr (chown)")

            # Verify 9p path traversal (`..`) fails closed.
            traversal_blocked = False
            try:
                p9.walk(1, [".."], newfid=2)
            except NinePError:
                traversal_blocked = True
            if not traversal_blocked:
                raise AssertionError("9p2000.L failed to reject '..' traversal above /work root")

            probe_filename = f"handover-probe-{nonce}.txt"
            probe_file_created = False
            try:
                p9.walk(1, [], newfid=3)
                p9.lcreate(3, probe_filename, P9_DOTL_RDWR | P9_DOTL_TRUNC, 0o644)
                probe_file_created = True
                part1 = f"PART1_{nonce}\n".encode("utf-8")
                written1 = p9.write(3, part1, offset=0)
                if written1 != len(part1):
                    raise AssertionError(f"9p pre-handover write short: {written1} != {len(part1)}")

                # 3. Pre-expiry auth ping + cross-origin refusal + fenced dual-socket HANDOVER #1 (JSON)
                #    with active in-flight traffic!
                st_ping_bad, _, _ = client.request(
                    f"{desk_base_url}/api/auth/ping",
                    headers={"Origin": "https://attacker.example.invalid"},
                    jar=jar_a,
                )
                if st_ping_bad != 403:
                    raise AssertionError(
                        f"GET /desktop/api/auth/ping bad Origin returned HTTP {st_ping_bad}, expected 403"
                    )

                st_ping, _, raw_ping = client.request(
                    f"{desk_base_url}/api/auth/ping",
                    headers={"Origin": origin},
                    jar=jar_a,
                )
                if st_ping != 200:
                    raise AssertionError(f"GET /desktop/api/auth/ping returned HTTP {st_ping}, expected 200")
                ping_data = json.loads(raw_ping.decode("utf-8"))
                if ping_data.get("ok") is not True or ping_data.get("sub_hash") != hash_a:
                    raise AssertionError(f"unexpected /desktop/api/auth/ping payload: {ping_data}")
                if int(ping_data.get("handover_at_s") or 0) >= int(ping_data.get("expires_in_s") or 0):
                    raise AssertionError(f"invalid handover timing in ping payload: {ping_data}")

                # Send line2 on old_ws WITHOUT waiting for output so frames are actively in flight across handover!
                wisp.send_stream_data(10, encode_exec_frame(EXEC_STDIN, f"INFLIGHT_{nonce}\n".encode("utf-8")))
                ws2 = _open_wisp_ws(jar_a, f"{desk_base_path}/ws/wisp/{sid_a}?epoch=2&handover={conn_id_1}")
                ack1 = wisp.handover_to(ws2, new_epoch=2, use_binary=False, send_client_fence=True)
                migrated1 = set(ack1.get("migrated_streams") or [])
                if not {10, 20}.issubset(migrated1):
                    raise AssertionError(f"JSON HANDOVER did not migrate streams {{10, 20}}: {ack1}")
                conn_id_2 = wisp.conn_id

                # 4. Stale handover replay targeting retired `conn_id_1` MUST fail closed with 404 (L6)!
                stale_replay_status = _ws_expect_rejected(
                    host=host,
                    port=port,
                    path=f"{desk_base_path}/ws/wisp/{sid_a}?epoch=3&handover={conn_id_1}",
                    use_tls=use_tls,
                    ca_file=cfg.ca_file,
                    headers={"Cookie": jar_a.header_for(host), "Origin": origin},
                    expected_statuses={404},
                    timeout=cfg.timeout_seconds,
                    label="stale Wisp HANDOVER replay on retired conn_id",
                )

                # 5. Binary `0x05` `WISP_PKT_HANDOVER` (#2, epoch=3) with active in-flight traffic while BOTH streams stay open (L6)!
                wisp.send_stream_data(10, encode_exec_frame(EXEC_STDIN, f"INFLIGHT2_{nonce}\n".encode("utf-8")))
                ws3 = _open_wisp_ws(jar_a, f"{desk_base_path}/ws/wisp/{sid_a}?epoch=3&handover={conn_id_2}")
                ack2 = wisp.handover_to(ws3, new_epoch=3, use_binary=True, send_client_fence=True)
                migrated2 = set(ack2.get("migrated_streams") or [])
                if not {10, 20}.issubset(migrated2):
                    raise AssertionError(f"binary 0x05 HANDOVER did not migrate streams {{10, 20}}: {ack2}")

                # Send final line on WS #3 and prove ALL pre/in-flight/post exec lines arrived with ZERO dropped bytes!
                wisp.send_stream_data(10, encode_exec_frame(EXEC_STDIN, f"POST_{nonce}\n".encode("utf-8")))
                wisp.send_stream_data(10, encode_exec_frame(EXEC_STDIN_EOF, b""))
                exec_exit_code: int | None = None
                post_deadline = time.monotonic() + cfg.timeout_seconds
                while exec_exit_code is None and time.monotonic() < post_deadline:
                    for ftype, payload in wisp.recv_exec_frames(10, exec_dec):
                        if ftype == EXEC_STDOUT:
                            all_exec_out.extend(payload)
                        elif ftype == EXEC_EXIT:
                            exec_exit_code = _decode_exec_exit(payload)
                if (
                    exec_exit_code != 0
                    or f"EXEC_INFLIGHT:INFLIGHT_{nonce}".encode("utf-8") not in all_exec_out
                    or f"EXEC_INFLIGHT2:INFLIGHT2_{nonce}".encode("utf-8") not in all_exec_out
                    or f"EXEC_AFTER:POST_{nonce}".encode("utf-8") not in all_exec_out
                ):
                    raise AssertionError(
                        f"exec stream lost bytes across dual HANDOVER: exit={exec_exit_code}, out={bytes(all_exec_out)!r}"
                    )

                # Continue already-open 9p2000.L fid (fid=3) across WS #3 and read back byte-for-byte!
                part2 = f"PART2_{nonce}\n".encode("utf-8")
                written2 = p9.write(3, part2, offset=len(part1))
                if written2 != len(part2):
                    raise AssertionError(f"9p post-handover write short: {written2} != {len(part2)}")
                p9.clunk(3)
                p9.walk(1, [probe_filename], newfid=4)
                p9.lopen(4, P9_DOTL_RDONLY)
                read_back = p9.read(4, 0, 4096)
                p9.clunk(4)
                expected_bytes = part1 + part2
                if read_back != expected_bytes:
                    raise AssertionError(
                        f"9p2000.L file data mismatch across HANDOVER: got {read_back!r}, expected {expected_bytes!r}"
                    )
            finally:
                if probe_file_created:
                    try:
                        p9.unlinkat(1, probe_filename)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    p9.clunk(1)
                except Exception:  # noqa: BLE001
                    pass

            # Confirm non-root UID via oneshot `nexus-exec` on WS #3.
            uid_rc, uid_out, _ = _exec_oneshot(wisp, 30, ["id", "-u"])
            uid_str = uid_out.decode("utf-8", errors="replace").strip()
            if uid_rc != 0 or uid_str == "0" or not uid_str.isdigit():
                raise AssertionError(f"desktop session must execute non-root: rc={uid_rc}, id -u={uid_str!r}")

            return {
                "sessionId": sid_a,
                "cswshPostStatuses": [st_no_orig, st_bad_orig],
                "cswshWispStatuses": [ws_no_orig_status, ws_bad_orig_status],
                "blockedTargetsVerified": len(blocked_targets),
                "ninePUidGid": f"{root_uid}:{root_gid}",
                "ninePChownBlocked": chown_blocked,
                "ninePTraversalBlocked": traversal_blocked,
                "authPingHandoverAtS": ping_data.get("handover_at_s"),
                "authPingExpiresInS": ping_data.get("expires_in_s"),
                "handoverPrevConnId": conn_id_1,
                "handoverNewConnId": wisp.conn_id,
                "handoverMigratedStreams": sorted(migrated2),
                "serverFenceSeen": bool(ack1.get("_server_fence_seen") and ack2.get("_server_fence_seen")),
                "binaryHandoverVerified": True,
                "staleHandoverReplayStatus": stale_replay_status,
                "execAnd9pSurvivedOldWsClose": True,
                "nonRootExecUid": int(uid_str),
            }

        ok_wisp = _run_step("desktop_wisp_exec_9p_and_handover", _check_4)

        # ------------------------------------------------------------------
        # Check 5: Multi-user isolation (uniform 404 on sessions, handover, & PVC wipe)
        # ------------------------------------------------------------------
        def _check_5() -> dict[str, Any]:
            nonlocal jar_b, me_b, sess_b
            if not ok_wisp or jar_a is None or not sess_a:
                raise RuntimeError("skipped because desktop_wisp_exec_9p_and_handover failed")
            hash_a = str(me_a["owner_sub_hash"])
            sid_a = str(sess_a["session_id"])

            if cfg.connect_url and not cfg.user_b.resolve_cookie(src_env):
                jar_b, st_pb, _, _ = _authenticate_connect_portal(
                    client,
                    connect_url=cfg.connect_url,
                    user=cfg.user_b,
                    expected_idp_target=idp_target_global,
                    env=src_env,
                )
                if st_pb != 200:
                    raise AssertionError(f"userB Connect Portal login returned HTTP {st_pb}")
                st_db, _, _, _ = _enter_desktop_via_silent_sso(
                    client, jar=jar_b, desktop_url=desk_root_url, use_tls=use_tls
                )
                if st_db != 200:
                    raise AssertionError(f"userB Silent SSO into desktop returned HTTP {st_db}")
                st_meb, _, raw_meb = client.request(f"{desk_base_url}/api/me", jar=jar_b)
                if st_meb != 200:
                    raise AssertionError(f"userB GET /desktop/api/me returned HTTP {st_meb}")
                me_b = json.loads(raw_meb.decode("utf-8"))
            else:
                jar_b, me_b = authenticate_via_oidc(
                    client,
                    terminal_url=desk_root_url,
                    origin=origin,
                    user=cfg.user_b,
                    env=src_env,
                )

            hash_b = str(me_b.get("owner_sub_hash") or "")
            if not OWNER_HASH_RE.fullmatch(hash_b) or hash_b == hash_a:
                raise AssertionError(f"userB must have distinct valid owner_sub_hash (a={hash_a!r}, b={hash_b!r})")

            sess_b = _create_desktop_session(jar_b, "desktop-probe-b")
            sid_b = str(sess_b["session_id"])
            if sess_b.get("slot_id") == sess_a.get("slot_id"):
                raise AssertionError("userA and userB must never share a pod/slot")

            # UserB list MUST NOT contain userA's session.
            st_lb, _, raw_lb = client.request(f"{desk_base_url}/api/sessions", jar=jar_b)
            if st_lb != 200:
                raise AssertionError(f"userB GET /desktop/api/sessions returned HTTP {st_lb}")
            b_ids = {str(s.get("session_id")) for s in json.loads(raw_lb).get("sessions", [])}
            if sid_a in b_ids:
                raise AssertionError("userB /desktop/api/sessions leaked userA session")

            # Uniform 404 across ALL cross-user REST endpoints targeting userA's session!
            for method, suffix, payload in (
                ("GET", f"/api/sessions/{sid_a}", None),
                ("POST", f"/api/sessions/{sid_a}/reset", {}),
                ("DELETE", f"/api/sessions/{sid_a}", None),
                ("POST", f"/api/sessions/{sid_a}/delegated-actor", {}),
                (
                    "POST",
                    f"/api/sessions/{sid_a}/git-push-grant",
                    {"repository": "org/repo", "credential_secret": "tok", "human_confirmed": True},
                ),
            ):
                st_x, _, _ = client.request(
                    f"{desk_base_url}{suffix}",
                    method=method,
                    headers={"Origin": origin},
                    body=payload,
                    jar=jar_b,
                )
                if st_x != 404:
                    raise AssertionError(
                        f"cross-user {method} /desktop{suffix} returned HTTP {st_x}, expected uniform 404"
                    )

            # Cross-user Wisp connect AND cross-user Wisp HANDOVER hijack MUST return uniform 404!
            active_conn_a = open_wisp_clients[-1].conn_id if open_wisp_clients else "wisp-deadbeef"
            ws_cross_direct = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{desk_base_path}/ws/wisp/{sid_a}?epoch=1",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_b.header_for(host), "Origin": origin},
                expected_statuses={404},
                timeout=cfg.timeout_seconds,
                label="cross-user Wisp connect to userA session",
            )
            ws_cross_handover_a = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{desk_base_path}/ws/wisp/{sid_a}?epoch=3&handover={active_conn_a}",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_b.header_for(host), "Origin": origin},
                expected_statuses={404},
                timeout=cfg.timeout_seconds,
                label="cross-user Wisp HANDOVER hijack on userA session",
            )
            ws_cross_handover_b = _ws_expect_rejected(
                host=host,
                port=port,
                path=f"{desk_base_path}/ws/wisp/{sid_b}?epoch=2&handover={active_conn_a}",
                use_tls=use_tls,
                ca_file=cfg.ca_file,
                headers={"Cookie": jar_b.header_for(host), "Origin": origin},
                expected_statuses={404},
                timeout=cfg.timeout_seconds,
                label="cross-user Wisp HANDOVER referencing userA conn_id on userB session",
            )

            # Cross-user persistent `/work` PVC wipe MUST return uniform 404!
            pvc_a = f"work-{hash_a}"
            st_wipe_cross, _, _ = client.request(
                f"{desk_base_url}/api/work-volume/wipe",
                method="POST",
                headers={"Origin": origin},
                body={"pvc_name": pvc_a, "confirm_phrase": f"WIPE {pvc_a}"},
                jar=jar_b,
            )
            if st_wipe_cross != 404:
                raise AssertionError(
                    f"cross-user POST /desktop/api/work-volume/wipe returned HTTP {st_wipe_cross}, expected uniform 404"
                )

            pvc_details: dict[str, Any] = {
                "workVolumeMode": cfg.expected_work_volume_mode,
                "crossUserWipeStatus": st_wipe_cross,
                "k8sPvcVerified": False,
            }
            if cfg.expected_work_volume_mode == "persistent-per-user":
                # Unconfirmed wipe by owner MUST fail closed (400) while preserving PVC!
                st_wipe_bad, _, _ = client.request(
                    f"{desk_base_url}/api/work-volume/wipe",
                    method="POST",
                    headers={"Origin": origin},
                    body={"confirm_phrase": "yes"},
                    jar=jar_a,
                )
                if st_wipe_bad != 400:
                    raise AssertionError(
                        f"unconfirmed POST /desktop/api/work-volume/wipe returned HTTP {st_wipe_bad}, expected 400"
                    )
                pvc_details["unconfirmedOwnerWipeStatus"] = st_wipe_bad

                # Reset VM recycles pod while strictly preserving `work-<owner-sub-hash>` PVC!
                # Close open Wisp sockets cleanly first so Reset VM swaps the slot smoothly.
                for wc in list(open_wisp_clients):
                    wc.close(1000, "pre-reset close")
                open_wisp_clients.clear()

                old_slot_a = str(sess_a["slot_id"])
                st_rst, _, raw_rst = client.request(
                    f"{desk_base_url}/api/sessions/{sid_a}/reset",
                    method="POST",
                    headers={"Origin": origin},
                    body={},
                    jar=jar_a,
                )
                if st_rst != 200:
                    raise AssertionError(f"POST /desktop/api/sessions/{sid_a}/reset returned HTTP {st_rst}")
                rst_doc = json.loads(raw_rst.decode("utf-8"))
                new_slot_a = str(rst_doc.get("slot_id") or "")
                if not new_slot_a or new_slot_a == old_slot_a:
                    raise AssertionError(f"Reset VM did not recycle pod: old={old_slot_a!r}, new={new_slot_a!r}")
                sess_a["slot_id"] = new_slot_a
                pvc_details["resetVmSwappedPod"] = True

                if cfg.terminal_namespace and not cfg.allow_http_only:
                    pvcs = {p["metadata"]["name"]: p for p in _kubectl_list_work_pvcs(cfg)}
                    lp = cfg.label_prefix
                    for expected_pvc, expected_hash in ((pvc_a, hash_a), (f"work-{hash_b}", hash_b)):
                        pvc_obj = pvcs.get(expected_pvc)
                        if pvc_obj is None:
                            raise AssertionError(
                                f"expected persistent PVC {expected_pvc!r} missing in namespace {cfg.terminal_namespace!r}"
                            )
                        lbls = (pvc_obj.get("metadata") or {}).get("labels") or {}
                        if lbls.get(f"{lp}/owner-sub-hash") != expected_hash:
                            raise AssertionError(f"PVC {expected_pvc!r} owner-sub-hash mismatch: {lbls}")
                        modes = (pvc_obj.get("spec") or {}).get("accessModes") or []
                        if modes not in (["ReadWriteOnce"], ["ReadWriteOncePod"]):
                            raise AssertionError(
                                f"PVC {expected_pvc!r} accessModes={modes!r} not in (['ReadWriteOnce'], ['ReadWriteOncePod'])"
                            )
                    pvc_details["k8sPvcVerified"] = True

            return {
                "userAOwnerHash": hash_a,
                "userBOwnerHash": hash_b,
                "crossUserWispDirectStatus": ws_cross_direct,
                "crossUserWispHandoverStatuses": [ws_cross_handover_a, ws_cross_handover_b],
                "pvcIsolation": pvc_details,
            }

        ok_iso = _run_step("desktop_multi_user_isolation", _check_5)

        # ------------------------------------------------------------------
        # Check 6: Downstream identity (`GIT_*`, `git-credential-nexus`, `X-Nexus-Delegated-Actor`)
        #          & zero-key Responses API + SystemOne fail-safe via `core.gateway`
        # ------------------------------------------------------------------
        def _check_6() -> dict[str, Any]:
            if not ok_iso or jar_a is None or not sess_a:
                raise RuntimeError("skipped because desktop_multi_user_isolation failed")
            hash_a = str(me_a["owner_sub_hash"])
            sid_a = str(sess_a["session_id"])

            # Open a fresh live Wisp connection to userA's post-reset pod for real in-pod Check 6 verification!
            ws_c6 = _open_wisp_ws(jar_a, f"{desk_base_path}/ws/wisp/{sid_a}?epoch=1")
            wisp_c6 = _SyncWispClient(ws_c6, timeout=cfg.timeout_seconds)
            open_wisp_clients.append(wisp_c6)

            # 1. Client-supplied `GIT_AUTHOR_*` override MUST fail closed with 400 + verify REAL in-pod `GIT_*` env!
            st_git_spoof, _, raw_git_spoof = client.request(
                f"{desk_base_url}/api/sessions",
                method="POST",
                headers={"Origin": origin},
                body={"title": "git-spoof", "GIT_AUTHOR_NAME": "Spoofed Author"},
                jar=jar_a,
            )
            _record_if_created(jar_a, st_git_spoof, raw_git_spoof)
            if st_git_spoof != 400:
                raise AssertionError(
                    f"POST /desktop/api/sessions with GIT_AUTHOR_NAME override returned HTTP {st_git_spoof}, expected 400"
                )

            git_rc, git_out, _ = _exec_oneshot(
                wisp_c6,
                40,
                [
                    "sh",
                    "-c",
                    'printf "GIT_AUTHOR_NAME=%s\\nGIT_AUTHOR_EMAIL=%s\\nGIT_COMMITTER_NAME=%s\\nGIT_COMMITTER_EMAIL=%s\\n" '
                    '"${GIT_AUTHOR_NAME:-}" "${GIT_AUTHOR_EMAIL:-}" "${GIT_COMMITTER_NAME:-}" "${GIT_COMMITTER_EMAIL:-}"',
                ],
            )
            if git_rc != 0:
                raise AssertionError(f"in-pod GIT_* env inspection failed with rc={git_rc}")
            observed_git_env: dict[str, str] = {}
            for line in git_out.decode("utf-8", errors="replace").splitlines():
                if "=" in line:
                    gk, gv = line.split("=", 1)
                    observed_git_env[gk.strip()] = gv.strip()

            git_identity_verified = False
            check_git_env = bool(cfg.user_a.email or cfg.expected_git_host)
            if check_git_env:
                author_name = observed_git_env.get("GIT_AUTHOR_NAME", "")
                committer_name = observed_git_env.get("GIT_COMMITTER_NAME", "")
                author_email = observed_git_env.get("GIT_AUTHOR_EMAIL", "")
                committer_email = observed_git_env.get("GIT_COMMITTER_EMAIL", "")
                names_ok = author_name == cfg.user_a.username and committer_name == cfg.user_a.username
                if cfg.user_a.email:
                    emails_ok = author_email == cfg.user_a.email and committer_email == cfg.user_a.email
                else:
                    # Without explicit userA.email, verify non-empty email / users.noreply.<gitHost> fallback!
                    emails_ok = (
                        bool(author_email)
                        and "@" in author_email
                        and author_email == committer_email
                    )
                if names_ok and emails_ok:
                    git_identity_verified = True
                elif not cfg.allow_skip_in_pod_checks:
                    bad_keys = []
                    if author_name != cfg.user_a.username:
                        bad_keys.append("GIT_AUTHOR_NAME")
                    if committer_name != cfg.user_a.username:
                        bad_keys.append("GIT_COMMITTER_NAME")
                    if not emails_ok:
                        bad_keys.extend(["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"])
                    raise AssertionError(
                        f"in-pod Git identity env missing/mismatched for keys {bad_keys} "
                        "(or explicitly set allowSkipInPodChecks: true)"
                    )

            # 2. Host-pinned memory-only `git-credential-nexus` & short-lived push grants (try/finally revoke!).
            git_grant_details: dict[str, Any] = {"checked": False}
            if not cfg.expected_git_host and not cfg.allow_skip_in_pod_checks:
                raise AssertionError(
                    "expectedGitHost is required for Check 6 Git credential verification "
                    "(or explicitly set allowSkipInPodChecks: true)"
                )
            if cfg.expected_git_host:
                repo_path = cfg.expected_git_repo or "sample-factory/desktop-sample"
                # (a) Unconfirmed grant MUST fail closed (403).
                st_unconf, _, _ = client.request(
                    f"{desk_base_url}/api/sessions/{sid_a}/git-push-grant",
                    method="POST",
                    headers={"Origin": origin},
                    body={
                        "repository": repo_path,
                        "credential_secret": "ephemeral-probe-token",
                        "human_confirmed": False,
                    },
                    jar=jar_a,
                )
                if st_unconf != 403:
                    raise AssertionError(f"unconfirmed git-push-grant returned HTTP {st_unconf}, expected 403")

                # (b) `human: true` JWT passed as credential_secret MUST fail closed (403, D19/W5).
                st_human_jwt, _, _ = client.request(
                    f"{desk_base_url}/api/sessions/{sid_a}/git-push-grant",
                    method="POST",
                    headers={"Origin": origin},
                    body={
                        "repository": repo_path,
                        "credential_secret": _make_fake_human_true_jwt(),
                        "human_confirmed": True,
                    },
                    jar=jar_a,
                )
                if st_human_jwt != 403:
                    raise AssertionError(
                        f"git-push-grant with human:true JWT returned HTTP {st_human_jwt}, expected 403"
                    )

                # (c) Confirmed short-lived grant succeeds (`201`) and omits `credential_secret` in public JSON.
                grant_secret = f"probe-git-grant-{secrets.token_hex(8)}"
                st_grant, _, raw_grant = client.request(
                    f"{desk_base_url}/api/sessions/{sid_a}/git-push-grant",
                    method="POST",
                    headers={"Origin": origin},
                    body={
                        "repository": repo_path,
                        "credential_secret": grant_secret,
                        "credential_username": "oauth2",
                        "human_confirmed": True,
                        "ttl_seconds": 120,
                    },
                    jar=jar_a,
                )
                if st_grant != 201:
                    raise AssertionError(f"confirmed git-push-grant returned HTTP {st_grant}")
                if grant_secret.encode("utf-8") in raw_grant:
                    raise AssertionError("git-push-grant response leaked credential_secret")
                grant_doc = json.loads(raw_grant.decode("utf-8"))
                grant_id = str(grant_doc.get("grant_id") or "")
                if not grant_id or grant_doc.get("allowed_host") != cfg.expected_git_host:
                    raise AssertionError(
                        f"unexpected git-push-grant metadata (grant_id_present={bool(grant_id)}, "
                        f"allowed_host={grant_doc.get('allowed_host')!r})"
                    )

                helper_verified = False
                helper_mode = "skipped"
                zero_files_home = False
                zero_files_work = False
                try:
                    if cfg.git_credential_endpoint:
                        helper_mode = "loopback-endpoint"
                        cred_tok = src_env.get(cfg.git_credential_token_env, "") if cfg.git_credential_token_env else ""
                        if not cred_tok:
                            raise RuntimeError(
                                f"gitCredentialEndpoint is set but env {cfg.git_credential_token_env!r} is empty"
                            )
                        with tempfile.TemporaryDirectory(prefix="nexus-git-cred-probe-") as td:
                            work_probe_dir = Path(td)
                            home_probe_dir = work_probe_dir / "home"
                            cwd_probe_dir = work_probe_dir / "work"
                            home_probe_dir.mkdir()
                            cwd_probe_dir.mkdir()
                            helper_env = {
                                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                "HOME": str(home_probe_dir),
                                "NEXUS_GIT_CREDENTIAL_URL": cfg.git_credential_endpoint,
                                "NEXUS_GIT_CREDENTIAL_TOKEN": cred_tok,
                                "NEXUS_SESSION_ID": sid_a,
                                "NEXUS_OWNER_SUB_HASH": hash_a,
                            }
                            p_ok = subprocess.run(
                                [sys.executable, str(GIT_CREDENTIAL_HELPER_PATH), "get"],
                                input=f"protocol=https\nhost={cfg.expected_git_host}\npath={repo_path}.git\n\n",
                                capture_output=True,
                                text=True,
                                cwd=str(cwd_probe_dir),
                                env=helper_env,
                                timeout=10.0,
                                check=False,
                            )
                            if p_ok.returncode != 0 or f"password={grant_secret}" not in p_ok.stdout:
                                raise AssertionError(
                                    f"git-credential-nexus get for declared host failed (rc={p_ok.returncode})"
                                )
                            for bad_host in ("foreign-git.example.invalid", "127.0.0.1"):
                                p_bad = subprocess.run(
                                    [sys.executable, str(GIT_CREDENTIAL_HELPER_PATH), "get"],
                                    input=f"protocol=https\nhost={bad_host}\npath={repo_path}.git\n\n",
                                    capture_output=True,
                                    text=True,
                                    cwd=str(cwd_probe_dir),
                                    env=helper_env,
                                    timeout=10.0,
                                    check=False,
                                )
                                if p_bad.returncode == 0 or "password=" in p_bad.stdout:
                                    raise AssertionError(
                                        f"git-credential-nexus MUST refuse host {bad_host!r} (rc={p_bad.returncode})"
                                    )
                            p_store = subprocess.run(
                                [sys.executable, str(GIT_CREDENTIAL_HELPER_PATH), "store"],
                                input=(
                                    f"protocol=https\nhost={cfg.expected_git_host}\npath={repo_path}.git\n"
                                    f"username=oauth2\npassword={grant_secret}\n\n"
                                ),
                                capture_output=True,
                                text=True,
                                cwd=str(cwd_probe_dir),
                                env=helper_env,
                                timeout=10.0,
                                check=False,
                            )
                            if p_store.returncode != 0:
                                raise AssertionError(f"git-credential-nexus store returned {p_store.returncode}")
                            home_files = list(home_probe_dir.rglob("*"))
                            work_files = list(cwd_probe_dir.rglob("*"))
                            if home_files or work_files:
                                raise AssertionError(
                                    f"git-credential-nexus store wrote unexpected file(s) "
                                    f"(home={len(home_files)}, work={len(work_files)})"
                                )
                            zero_files_home = True
                            zero_files_work = True
                            helper_verified = True
                    elif not cfg.allow_skip_in_pod_checks:
                        # Real-cluster path (R2-H1, L3): resolve `/opt/terminal-workbench/desktop/git-credential-nexus`
                        # explicitly (not on exec_9p's minimal PATH) and verify zero files written in BOTH HOME and /work!
                        helper_mode = "in-pod-exec"
                        in_pod_git_py = (
                            "import json, os, pathlib, shutil, subprocess, sys, tempfile\n"
                            "host = os.environ['PROBE_GIT_HOST']\n"
                            "repo = os.environ['PROBE_GIT_REPO']\n"
                            "sec = os.environ['PROBE_GIT_SECRET']\n"
                            "default_bin = '/opt/terminal-workbench/desktop/git-credential-nexus'\n"
                            "helper = os.environ.get('PROBE_GIT_HELPER_PATH') or shutil.which('git-credential-nexus') or (default_bin if pathlib.Path(default_bin).is_file() else '')\n"
                            "if not helper or not pathlib.Path(helper).is_file():\n"
                            "  print(json.dumps({'error': 'git-credential-nexus binary not found'})); sys.exit(2)\n"
                            "work_dir = pathlib.Path(os.environ.get('NEXUS_WORK_DIR') or os.getcwd())\n"
                            "work_before = {str(p) for p in work_dir.rglob('*')} if work_dir.is_dir() else set()\n"
                            "with tempfile.TemporaryDirectory() as td:\n"
                            "  env = dict(os.environ); env['HOME'] = td\n"
                            "  cmd = [sys.executable, helper]\n"
                            "  p1 = subprocess.run(cmd + ['get'], input=f'protocol=https\\nhost={host}\\npath={repo}.git\\n\\n', text=True, capture_output=True, env=env, timeout=10)\n"
                            "  ok_get = (p1.returncode == 0 and f'password={sec}' in p1.stdout)\n"
                            "  bad_ok = True\n"
                            "  for bh in ('foreign-git.example.invalid', '127.0.0.1'):\n"
                            "    pb = subprocess.run(cmd + ['get'], input=f'protocol=https\\nhost={bh}\\npath={repo}.git\\n\\n', text=True, capture_output=True, env=env, timeout=10)\n"
                            "    if pb.returncode == 0 or 'password=' in pb.stdout: bad_ok = False\n"
                            "  ps = subprocess.run(cmd + ['store'], input=f'protocol=https\\nhost={host}\\npath={repo}.git\\nusername=oauth2\\npassword={sec}\\n\\n', text=True, capture_output=True, env=env, timeout=10)\n"
                            "  home_files = len(list(pathlib.Path(td).rglob('*')))\n"
                            "  work_after = {str(p) for p in work_dir.rglob('*')} if work_dir.is_dir() else set()\n"
                            "  new_work_files = len(work_after - work_before)\n"
                            "  print(json.dumps({'ok_get': ok_get, 'bad_refused': bad_ok, 'store_rc': ps.returncode, 'written_home': home_files, 'written_work': new_work_files}))\n"
                        )
                        git_exec_env = {
                            "PROBE_GIT_HOST": cfg.expected_git_host,
                            "PROBE_GIT_REPO": repo_path,
                            "PROBE_GIT_SECRET": grant_secret,
                        }
                        if src_env.get("PROBE_GIT_HELPER_PATH"):
                            git_exec_env["PROBE_GIT_HELPER_PATH"] = src_env["PROBE_GIT_HELPER_PATH"]
                        h_rc, h_out, _ = _exec_oneshot(
                            wisp_c6,
                            41,
                            ["python3", "-c", in_pod_git_py],
                            env=git_exec_env,
                        )
                        if h_rc != 0:
                            raise AssertionError(
                                f"in-pod git-credential-nexus verification failed with rc={h_rc} "
                                "(or explicitly set allowSkipInPodChecks: true)"
                            )
                        h_res = json.loads(h_out.decode("utf-8", errors="replace").strip() or "{}")
                        if (
                            h_res.get("ok_get") is not True
                            or h_res.get("bad_refused") is not True
                            or h_res.get("store_rc") != 0
                            or h_res.get("written_home") != 0
                            or h_res.get("written_work") != 0
                        ):
                            raise AssertionError(f"in-pod git-credential-nexus audit failed: {h_res}")
                        zero_files_home = True
                        zero_files_work = True
                        helper_verified = True
                finally:
                    # L3: Always revoke the probe push grant even if helper checks fail!
                    st_rev, _, _ = client.request(
                        f"{desk_base_url}/api/sessions/{sid_a}/git-push-grant/{grant_id}",
                        method="DELETE",
                        headers={"Origin": origin},
                        jar=jar_a,
                    )
                    if st_rev not in (200, 404):
                        cleanup_errors.append(f"DELETE git-push-grant/{grant_id} returned HTTP {st_rev}")

                git_grant_details = {
                    "checked": True,
                    "allowedHost": cfg.expected_git_host,
                    "unconfirmedStatus": st_unconf,
                    "humanTrueJwtStatus": st_human_jwt,
                    "helperMode": helper_mode,
                    "helperCliVerified": helper_verified,
                    "zeroFilesWritten": bool(zero_files_home and zero_files_work),
                    "zeroFilesWrittenInHome": zero_files_home,
                    "zeroFilesWrittenInWork": zero_files_work,
                }

            # 3. Signed `X-Nexus-Delegated-Actor` (`human: false`, opaque `sub_hash`, Stream SPIFFE `act`, zero PII).
            actor_details: dict[str, Any] = {"checked": False}
            if not cfg.spiffe_trust_domain and not cfg.allow_skip_in_pod_checks:
                raise AssertionError(
                    "spiffeTrustDomain is required for Check 6 delegated-actor verification "
                    "(or explicitly set allowSkipInPodChecks: true)"
                )
            if cfg.spiffe_trust_domain:
                st_act, _, raw_act = client.request(
                    f"{desk_base_url}/api/sessions/{sid_a}/delegated-actor",
                    method="POST",
                    headers={"Origin": origin},
                    body={},
                    jar=jar_a,
                )
                if st_act != 200:
                    raise AssertionError(f"POST /desktop/api/sessions/{sid_a}/delegated-actor returned HTTP {st_act}")
                act_doc = json.loads(raw_act.decode("utf-8"))
                if act_doc.get("header") != DELEGATED_ACTOR_HEADER or act_doc.get("human") is not False:
                    raise AssertionError(
                        f"unexpected delegated-actor envelope (header={act_doc.get('header')!r}, "
                        f"human={act_doc.get('human')!r})"
                    )
                assertion = str(act_doc.get("assertion") or "")
                segs = assertion.split(".")
                if len(segs) != 3:
                    raise AssertionError("delegated-actor assertion must be a 3-segment compact JWS")
                claims = _b64url_decode_json(segs[1])
                if claims.get("iss") != "terminal-broker":
                    raise AssertionError(f"unexpected delegated-actor iss: {claims.get('iss')!r}")
                if type(claims.get("human")) is not bool or claims.get("human") is not False:
                    raise AssertionError("delegated-actor human claim MUST be strict False")
                if claims.get("sub_hash") != hash_a or claims.get("session_id") != sid_a:
                    raise AssertionError("delegated-actor sub_hash/session_id binding mismatch")
                ttl = int(claims.get("exp", 0)) - int(claims.get("iat", 0))
                if not (1 <= ttl <= 300):
                    raise AssertionError(f"delegated-actor TTL out of bounds (1..300): {ttl}")
                expected_spiffe = (
                    f"spiffe://{cfg.spiffe_trust_domain}/stream/{cfg.stream_name}" if cfg.stream_name else ""
                )
                act_sub = str((claims.get("act") or {}).get("sub") or "")
                if expected_spiffe and act_sub != expected_spiffe:
                    raise AssertionError(f"delegated-actor act.sub={act_sub!r} != {expected_spiffe!r}")
                if not act_sub.startswith(f"spiffe://{cfg.spiffe_trust_domain}/stream/"):
                    raise AssertionError(f"invalid delegated-actor SPIFFE act.sub: {act_sub!r}")
                # Strict zero-PII audit across decoded claims.
                claims_str = json.dumps(claims)
                for bad_key in FORBIDDEN_PII_KEYS:
                    if bad_key != "sub" and bad_key in claims:
                        raise AssertionError(f"delegated-actor leaked forbidden PII key {bad_key!r}")
                if "@" in claims_str:
                    raise AssertionError("delegated-actor leaked email-like '@' value")
                if cfg.user_a.email and cfg.user_a.email in claims_str:
                    raise AssertionError("delegated-actor leaked userA email")

                sig_verified = False
                sig_alg = "unverified"
                if cfg.delegated_actor_public_key_file:
                    ed_pub = _build_ed25519_verifier_from_pem(Path(cfg.delegated_actor_public_key_file))
                    verifier = DelegatedActorVerifier(
                        algorithm="EdDSA",
                        ed25519_public_key=ed_pub,
                        expected_trust_domain=cfg.spiffe_trust_domain,
                        expected_stream=cfg.stream_name or None,
                    )
                    verified = verifier.verify(
                        assertion,
                        expected_stream=cfg.stream_name or None,
                        expected_sub_hash=hash_a,
                        expected_session_id=sid_a,
                        expected_trust_domain=cfg.spiffe_trust_domain,
                    )
                    if verified.human is not False:
                        raise AssertionError("cryptographically verified EdDSA delegated actor human != False")
                    sig_verified = True
                    sig_alg = "EdDSA"
                elif cfg.delegated_actor_hmac_env:
                    key_hex = src_env.get(cfg.delegated_actor_hmac_env, "").strip()
                    if not key_hex:
                        raise RuntimeError(
                            f"delegatedActorHmacEnv {cfg.delegated_actor_hmac_env!r} is unset or empty"
                        )
                    key_bytes = bytes.fromhex(key_hex)
                    verified = verify_delegated_actor(
                        assertion,
                        hmac_key=key_bytes,
                        expected_stream=cfg.stream_name or None,
                        expected_sub_hash=hash_a,
                        expected_session_id=sid_a,
                        expected_trust_domain=cfg.spiffe_trust_domain,
                    )
                    if verified.human is not False:
                        raise AssertionError("cryptographically verified HS256 delegated actor human != False")
                    sig_verified = True
                    sig_alg = "HS256"
                elif not cfg.allow_skip_in_pod_checks:
                    raise AssertionError(
                        "delegatedActorPublicKeyFile (preferred EdDSA) or delegatedActorHmacEnv is required "
                        "to cryptographically verify X-Nexus-Delegated-Actor (or set allowSkipInPodChecks: true)"
                    )

                actor_details = {
                    "checked": True,
                    "human": False,
                    "actSub": act_sub,
                    "ttlSeconds": ttl,
                    "signatureVerified": sig_verified,
                    "signatureAlg": sig_alg,
                    "zeroPii": True,
                }

            # 4. `codexMode` gateway-token gate & zero-key Responses API + SystemOne check.
            st_gt, _, raw_gt = client.request(
                f"{desk_base_url}/api/sessions/{sid_a}/gateway-token",
                method="POST",
                headers={"Origin": origin},
                body={},
                jar=jar_a,
            )
            if cfg.expected_codex_mode == "pod":
                if st_gt != 403:
                    raise AssertionError(
                        f"POST /desktop/api/sessions/{sid_a}/gateway-token in codexMode=pod returned HTTP {st_gt}, expected 403"
                    )
            else:
                if st_gt != 200:
                    raise AssertionError(
                        f"POST /desktop/api/sessions/{sid_a}/gateway-token in codexMode=tab returned HTTP {st_gt}"
                    )
                gt_doc = json.loads(raw_gt.decode("utf-8"))
                tok_ok = str(gt_doc.get("token") or "").startswith("ngt1.")
                if not tok_ok or gt_doc.get("human") is not False:
                    raise AssertionError(
                        f"unexpected tab gateway-token envelope (prefix_ok={tok_ok}, human={gt_doc.get('human')!r})"
                    )

            route_tier = cfg.expected_route_tier
            responses_path = f"/v1/{route_tier}/responses"
            systemone_path = f"/v1/{route_tier}/systemone"
            model_name = cfg.responses_model or "sample-responses-model"
            gateway_details: dict[str, Any] = {
                "checked": False,
                "routeTier": route_tier,
                "gatewayTokenStatus": st_gt,
            }

            def _validate_responses_payload(st_resp: int, resp_doc: dict[str, Any]) -> tuple[int, int, dict[str, bool]]:
                if st_resp != 200:
                    raise AssertionError(f"zero-key POST {responses_path} returned HTTP {st_resp}")
                usage = resp_doc.get("usage")
                if not isinstance(usage, dict) or not (
                    isinstance(usage.get("input_tokens"), int) and isinstance(usage.get("output_tokens"), int)
                ):
                    raise AssertionError("Responses API reply missing integer usage.{input_tokens,output_tokens}")
                header_strip_echo = False
                if "had_authorization" in resp_doc or "had_api_key" in resp_doc:
                    if resp_doc.get("had_authorization") is True or resp_doc.get("had_api_key") is True:
                        raise AssertionError("gateway forwarder failed to strip client auth headers")
                    header_strip_echo = (
                        resp_doc.get("had_authorization") is False and resp_doc.get("had_api_key") is False
                    )
                spiffe_echo = False
                if cfg.spiffe_trust_domain and cfg.stream_name and "observed_spiffe" in resp_doc:
                    exp_spiffe = f"spiffe://{cfg.spiffe_trust_domain}/stream/{cfg.stream_name}"
                    if resp_doc["observed_spiffe"] != exp_spiffe:
                        raise AssertionError(
                            f"gateway observed SPIFFE {resp_doc['observed_spiffe']!r} != {exp_spiffe!r}"
                        )
                    spiffe_echo = True
                actor_echo = False
                if "observed_delegated_actor" in resp_doc:
                    obs_act = str(resp_doc["observed_delegated_actor"] or "")
                    obs_segs = obs_act.split(".")
                    if len(obs_segs) != 3:
                        raise AssertionError("gateway did not receive valid X-Nexus-Delegated-Actor JWS")
                    obs_claims = _b64url_decode_json(obs_segs[1])
                    if type(obs_claims.get("human")) is not bool or obs_claims.get("human") is not False:
                        raise AssertionError("gateway received non-false human claim in X-Nexus-Delegated-Actor")
                    actor_echo = True
                return (
                    int(usage["input_tokens"]),
                    int(usage["output_tokens"]),
                    {
                        "headerStripEchoVerified": header_strip_echo,
                        "spiffeEchoVerified": spiffe_echo,
                        "delegatedActorEchoVerified": actor_echo,
                    },
                )

            stream_dc = str(
                desktop_config_cache.get("dataClass")
                or ("confidential" if route_tier == "self-hosted" else "normal")
            )
            raw_clr = desktop_config_cache.get("hostedModelClearance")
            hosted_clr: str | None = str(raw_clr).strip() if isinstance(raw_clr, str) and raw_clr.strip() else None

            if cfg.gateway_loopback_url:
                gw_base = cfg.gateway_loopback_url.rstrip("/")
                st_resp, _, raw_resp = client.request(
                    f"{gw_base}{responses_path}",
                    method="POST",
                    headers={
                        "Authorization": "Bearer canary-client-key-must-strip",
                        "X-Api-Key": "canary-api-key-must-strip",
                    },
                    body={"model": model_name, "input": "ws-ux-4e-probe"},
                )
                resp_doc = json.loads(raw_resp.decode("utf-8")) if st_resp == 200 else {}
                in_toks, out_toks, echo_flags = _validate_responses_payload(st_resp, resp_doc)

                s1_verdict = query_systemone_judge(
                    "cargo test --workspace",
                    endpoint_url=f"{gw_base}{systemone_path}",
                    routing_judge_mode="gateway-systemone",
                    stream=cfg.stream_name or "workbench",
                    sub_hash=hash_a,
                    stream_data_class=stream_dc,
                    hosted_model_clearance=hosted_clr,
                    timeout_seconds=min(3.0, cfg.timeout_seconds),
                )
                if cfg.expected_systemone_state == "absent":
                    if s1_verdict.target != "pod" or s1_verdict.degraded is not True or s1_verdict.cacheable is not False:
                        raise AssertionError(
                            f"absent SystemOne must degrade fail-safe to 'pod' with cacheable=False: {s1_verdict}"
                        )
                else:
                    if s1_verdict.degraded is True or s1_verdict.target not in ("tab", "pod"):
                        raise AssertionError(f"available SystemOne returned degraded/invalid verdict: {s1_verdict}")

                gateway_details = {
                    "checked": True,
                    "mode": "loopback-url",
                    "routeTier": route_tier,
                    "gatewayTokenStatus": st_gt,
                    "responsesStatus": st_resp,
                    "inputTokens": in_toks,
                    "outputTokens": out_toks,
                    **echo_flags,
                    "systemoneState": cfg.expected_systemone_state,
                    "systemoneFallbackDestination": s1_verdict.target,
                    "systemoneFallbackReason": s1_verdict.reason,
                    "systemoneFallbackCacheable": s1_verdict.cacheable,
                }
            elif cfg.expected_codex_mode == "pod" and not cfg.allow_skip_in_pod_checks:
                # Real-cluster path (R2-H2 + #185 convergence): discover pod loopback forwarder from
                # NEXUS_GATEWAY_LOOPBACK_URL or session_agent's generated ~/.nexus-agent/config.toml,
                # disable env proxies/redirects, and pass stream_data_class/hosted_model_clearance to
                # genuine `query_systemone_judge`.
                in_pod_gw_py = (
                    "import json, os, pathlib, re, sys, urllib.error, urllib.parse, urllib.request\n"
                    "class _NoRedir(urllib.request.HTTPRedirectHandler):\n"
                    "  def redirect_request(self, req, fp, code, msg, headers, newurl): return None\n"
                    "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedir())\n"
                    "base = os.environ.get('NEXUS_GATEWAY_LOOPBACK_URL', '').strip().rstrip('/')\n"
                    "if not base:\n"
                    "  cfg_p = pathlib.Path.home() / '.nexus-agent' / 'config.toml'\n"
                    "  if cfg_p.is_file():\n"
                    "    m = re.search(r'base_url\\s*=\\s*\"(http://127\\.0\\.0\\.1:\\d+)[^\"]*\"', cfg_p.read_text(encoding='utf-8'))\n"
                    "    if m: base = m.group(1)\n"
                    "base = base or 'http://127.0.0.1:18080'\n"
                    "tier = os.environ['PROBE_ROUTE_TIER']\n"
                    "model = os.environ['PROBE_RESPONSES_MODEL']\n"
                    "stream = os.environ.get('PROBE_STREAM_NAME') or 'workbench'\n"
                    "sub_hash = os.environ.get('PROBE_SUB_HASH') or 'unknown'\n"
                    "stream_dc = os.environ.get('PROBE_STREAM_DATA_CLASS') or 'normal'\n"
                    "hosted_clr = os.environ.get('PROBE_HOSTED_CLEARANCE') or None\n"
                    "req = urllib.request.Request(f'{base}/v1/{tier}/responses', "
                    "data=json.dumps({'model': model, 'input': 'ws-ux-4e-probe'}).encode('utf-8'), "
                    "headers={'Content-Type': 'application/json', 'Authorization': 'Bearer canary-strip', 'X-Api-Key': 'canary-strip'}, method='POST')\n"
                    "try:\n"
                    "  with opener.open(req, timeout=10) as r:\n"
                    "    r_st, r_doc = int(r.status), json.loads(r.read(65536).decode('utf-8'))\n"
                    "except urllib.error.HTTPError as e:\n"
                    "  r_st, r_doc = int(e.code), {}\n"
                    "except (urllib.error.URLError, OSError) as e:\n"
                    "  r_st, r_doc = 0, {'error': type(e).__name__}\n"
                    "wb = os.environ.get('PROBE_WORKBENCH_DIR') or '/opt/terminal-workbench'\n"
                    "if not pathlib.Path(wb, 'desktop', 'gateway_bridge.py').is_file():\n"
                    "  sys.stderr.write(f'gateway_bridge.py not found under {wb}\\n')\n"
                    "  raise SystemExit(2)\n"
                    "sys.path.insert(0, wb)\n"
                    "from desktop.gateway_bridge import query_systemone_judge\n"
                    "v = query_systemone_judge('cargo test --workspace', endpoint_url=f'{base}/v1/{tier}/systemone', routing_judge_mode='gateway-systemone', stream=stream, sub_hash=sub_hash, stream_data_class=stream_dc, hosted_model_clearance=hosted_clr, timeout_seconds=5.0)\n"
                    "s1_out = {'target': v.target, 'degraded': v.degraded, 'cacheable': v.cacheable, 'reason': v.reason, 'http_status': v.http_status}\n"
                    "print(json.dumps({'responses_status': r_st, 'responses_doc': r_doc, 'systemone': s1_out}))\n"
                )
                gw_exec_env = {
                    "PROBE_ROUTE_TIER": route_tier,
                    "PROBE_RESPONSES_MODEL": model_name,
                    "PROBE_STREAM_NAME": cfg.stream_name or "workbench",
                    "PROBE_SUB_HASH": hash_a,
                    "PROBE_STREAM_DATA_CLASS": stream_dc,
                    "PROBE_HOSTED_CLEARANCE": hosted_clr or "",
                }
                if src_env.get("PROBE_WORKBENCH_DIR"):
                    gw_exec_env["PROBE_WORKBENCH_DIR"] = src_env["PROBE_WORKBENCH_DIR"]
                gw_rc, gw_out, gw_err = _exec_oneshot(
                    wisp_c6,
                    42,
                    ["python3", "-c", in_pod_gw_py],
                    env=gw_exec_env,
                )
                if gw_rc != 0:
                    err_txt = gw_err.decode("utf-8", errors="replace").strip()
                    raise AssertionError(
                        f"in-pod gateway Responses API verification failed with rc={gw_rc}"
                        + (f" ({err_txt})" if err_txt else "")
                        + " (or explicitly set allowSkipInPodChecks: true)"
                    )
                gw_res = json.loads(gw_out.decode("utf-8", errors="replace").strip() or "{}")
                in_toks, out_toks, echo_flags = _validate_responses_payload(
                    int(gw_res.get("responses_status") or 0),
                    gw_res.get("responses_doc") or {},
                )
                s1 = gw_res.get("systemone") or {}
                s1_target = str(s1.get("target") or "")
                s1_degraded = bool(s1.get("degraded"))
                s1_cacheable = bool(s1.get("cacheable"))
                s1_reason = str(s1.get("reason") or "")
                if cfg.expected_systemone_state == "absent":
                    if s1_target != "pod" or not s1_degraded or s1_cacheable:
                        raise AssertionError(
                            f"expectedSystemOneState='absent' must degrade fail-safe to pod/cacheable=False: {s1}"
                        )
                else:
                    if s1_degraded or s1_target not in ("tab", "pod"):
                        raise AssertionError(
                            f"expectedSystemOneState='available' returned degraded/invalid in-pod verdict: {s1}"
                        )

                gateway_details = {
                    "checked": True,
                    "mode": "in-pod-exec",
                    "routeTier": route_tier,
                    "gatewayTokenStatus": st_gt,
                    "responsesStatus": int(gw_res.get("responses_status") or 0),
                    "inputTokens": in_toks,
                    "outputTokens": out_toks,
                    **echo_flags,
                    "systemoneState": cfg.expected_systemone_state,
                    "systemoneFallbackDestination": s1_target,
                    "systemoneFallbackReason": s1_reason,
                    "systemoneFallbackCacheable": s1_cacheable,
                }
            elif not cfg.allow_skip_in_pod_checks:
                raise AssertionError(
                    f"gateway verification cannot be skipped for codexMode={cfg.expected_codex_mode!r} "
                    "(configure gatewayLoopbackUrl or explicitly set allowSkipInPodChecks: true)"
                )

            return {
                "gitOverrideSpoofStatus": st_git_spoof,
                "gitIdentityInPodVerified": git_identity_verified,
                "gitPushGrant": git_grant_details,
                "delegatedActor": actor_details,
                "gatewayResponses": gateway_details,
            }

        _run_step("desktop_downstream_identity_and_gateway", _check_6)
    finally:
        for wc in reversed(open_wisp_clients):
            wc.close(1000, "probe teardown")
        for jar, sid in reversed(created_sessions):
            try:
                st_del, _, _ = client.request(
                    f"{desk_base_url}/api/sessions/{sid}",
                    method="DELETE",
                    headers={"Origin": origin},
                    jar=jar,
                )
                if st_del not in (200, 404):
                    cleanup_errors.append(f"DELETE /desktop/api/sessions/{sid} returned HTTP {st_del}")
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"DELETE /desktop/api/sessions/{sid} error: {exc}")
        if cfg.wipe_test_pvcs_on_cleanup and cfg.expected_work_volume_mode == "persistent-per-user":
            for jar, me in ((jar_a, me_a), (jar_b, me_b)):
                ohash = str(me.get("owner_sub_hash") or "")
                if jar is not None and OWNER_HASH_RE.fullmatch(ohash):
                    pvc_name = f"work-{ohash}"
                    try:
                        st_w, _, _ = client.request(
                            f"{desk_base_url}/api/work-volume/wipe",
                            method="POST",
                            headers={"Origin": origin},
                            body={"confirm_phrase": f"WIPE {pvc_name}"},
                            jar=jar,
                        )
                        if st_w not in (200, 404):
                            cleanup_errors.append(f"cleanup wipe {pvc_name} returned HTTP {st_w}")
                    except Exception as exc:  # noqa: BLE001
                        cleanup_errors.append(f"cleanup wipe {pvc_name} error: {exc}")

    total_ms = (time.monotonic() - start_all) * 1000.0
    all_passed = all(c.passed for c in checks) and not cleanup_errors and len(checks) == 6
    return ProbeReport(
        schema=PROBE_SCHEMA,
        target_url=desktop_url_effective,
        passed=all_passed,
        total_duration_ms=total_ms,
        checks=checks,
        cleanup_errors=cleanup_errors,
    )
