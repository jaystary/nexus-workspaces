#!/usr/bin/env python3
# Feature: WS-UX-4 — Zero-Key Responses Gateway Bridge & Fail-Safe SystemOne Judge (WS-UX-4d, #185)
"""Sidecar-isolated SPIFFE mTLS loopback forwarder, broker-authenticated control plane,
zero-key agent CLI config generator (`pod` & `tab`), generation-aware short-lived tab gateway
token manager, and zero-secret fail-safe `gateway-systemone` routing judge client.

Security invariants (SPEC.md §§5.7, 5.10, 6, D19, D26, W5, W10):
  - Zero model provider API keys or TypeSafe keys ever exist in the session pod or browser tab.
  - Runs as a dedicated non-root sidecar container (UID 65533, `PR_SET_DUMPABLE=0`) isolated from
    the user `session-agent` container (UID 65532); user processes NEVER mount `csi.spiffe.io` or
    read `svid_key.pem` and reach `SpiffeGatewayForwarder` strictly via `127.0.0.1:<loopbackPort>`.
  - `SpiffeGatewayForwarder` hot-reloads rotating `spiffe-helper` X.509-SVID PEMs off the event
    loop, strips all client-supplied `Authorization`/`X-Api-Key`/identity headers unconditionally,
    fails closed (`503`) if no fresh broker-pushed `X-Nexus-Delegated-Actor` (`human: false`,
    `<= 300 s`) is cached, optionally verifies the gateway peer's SPIFFE URI SAN, and forwards
    strictly allowlisted `/v1/{hosted,self-hosted}/{responses,chat/completions,systemone}` paths
    over TLS 1.3 mTLS to `core.gateway`.
  - In `codexMode: tab`, `auth = {command = "nexus-gateway-token"}` supplies a short-lived
    (`<= 300 s`, `human: false`, generation-bound) broker session token validated and stripped by
    the locked proxy BEFORE SPIFFE mTLS forwarding.
  - `query_systemone_judge` sends ONLY sanitized command head + structural shape (zero raw args or
    secrets), enforces `W10` hosted clearance, disables `HTTP(S)_PROXY` & redirects, enforces the
    `0.7` / `0.3` threshold table, keys verdicts by normalized command shape (never bare head),
    and ALWAYS degrades fail-safe to `"pod"` (never caching failed lookups).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

_DESKTOP_DIR = Path(__file__).resolve().parent
_WORKBENCH_DIR = _DESKTOP_DIR.parent
if str(_WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(_WORKBENCH_DIR))

try:
    from desktop.delegated_actor import (
        DELEGATED_ACTOR_HEADER,
        OWNER_SUB_HASH_RE,
        SESSION_ID_RE,
        STREAM_NAME_RE,
        CachedDelegatedActorHolder,
        DelegatedActorError,
    )
except ImportError:
    from .delegated_actor import (
        DELEGATED_ACTOR_HEADER,
        OWNER_SUB_HASH_RE,
        SESSION_ID_RE,
        STREAM_NAME_RE,
        CachedDelegatedActorHolder,
        DelegatedActorError,
    )

# Vendor-neutral defaults (Vorschlag); callers may override config_dir_name / exec_command / model.
DEFAULT_AGENT_CONFIG_DIR_NAME = ".nexus-agent"
AGENT_CONFIG_DIR_NAME = DEFAULT_AGENT_CONFIG_DIR_NAME
CODEX_CONFIG_DIR_NAME = ".codex"
DEFAULT_AGENT_EXEC_COMMAND: tuple[str, ...] = ("nexus-agent", "exec-server", "--listen", "stdio")
DEFAULT_MODEL_NAME = "default"

DEFAULT_LOOPBACK_HOST = "127.0.0.1"
DEFAULT_LOOPBACK_PORT = 18080
DEFAULT_CONTROL_PORT = 18081
DEFAULT_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_HEADER_TIMEOUT_SECONDS = 30.0
DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS = 300.0
MAX_FORWARD_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB bounded request/chunk payload
MAX_RESPONSE_HEADER_BYTES = 65536
MAX_CHUNK_HEADER_LINE_BYTES = 256
MAX_CHUNK_TRAILER_LINES = 64
MAX_CHUNK_TRAILER_BYTES = 8192
MAX_CONTROL_CLOCK_SKEW_SECONDS = 30.0
PR_SET_DUMPABLE = 4

TAB_TOKEN_PREFIX = "ngt1"
TAB_TOKEN_MAX_TTL_SECONDS = 300
TAB_TOKEN_SCOPE = "gateway:responses"

SYSTEMONE_TAB_THRESHOLD = 0.7
SYSTEMONE_POD_THRESHOLD = 0.3
STANDALONE_HOSTED_CLEARANCE_ALLOWLIST: frozenset[str] = frozenset({"public", "normal"})

HOSTED_GATEWAY_PATHS: frozenset[str] = frozenset(
    {
        "/v1/hosted/responses",
        "/v1/hosted/chat/completions",
        "/v1/hosted/systemone",
    }
)
SELF_HOSTED_GATEWAY_PATHS: frozenset[str] = frozenset(
    {
        "/v1/self-hosted/responses",
        "/v1/self-hosted/chat/completions",
        "/v1/self-hosted/systemone",
    }
)
ALLOWED_GATEWAY_PATHS: frozenset[str] = HOSTED_GATEWAY_PATHS | SELF_HOSTED_GATEWAY_PATHS
MAX_CONTROL_PROXY_ENVELOPE_BYTES = ((MAX_FORWARD_BODY_BYTES + 2) // 3) * 4 + 65536


def allowed_paths_for_route_tier(route_tier: str) -> frozenset[str]:
    """Returns the W10-compliant allowlisted gateway paths for `route_tier` (`hosted` | `self-hosted`)."""
    if route_tier == "self-hosted":
        return SELF_HOSTED_GATEWAY_PATHS
    if route_tier == "hosted":
        return ALLOWED_GATEWAY_PATHS
    raise ValueError(f"unsupported route_tier {route_tier!r} (expected 'hosted' or 'self-hosted')")

# Stripped unconditionally from client requests before forwarding to core.gateway.
STRIPPED_CLIENT_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "typesafe-api-key",
        "cookie",
        "x-nexus-delegated-actor",
        "x-nexus-attach-token",
        "x-agw-verified-stream",
        "x-workspace-stream",
        "x-forwarded-user",
        "x-forwarded-email",
        "x-forwarded-groups",
        "x-forwarded-preferred-username",
        "x-forwarded-access-token",
        "x-forwarded-client-cert",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
    }
)

ALLOWED_PASSTHROUGH_HEADERS: frozenset[str] = frozenset(
    {
        "content-type",
        "accept",
        "x-request-id",
        "traceparent",
        "tracestate",
    }
)

SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
SAFE_WORK_DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
SAFE_CONFIG_DIR_RE = re.compile(r"^\.[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,127}$")
SAFE_HEADER_VAL_RE = re.compile(r"^[\x20-\x7e\t]{0,4096}$")
SAFE_SUBCOMMAND_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{9,12}$")


class _NoRedirectHandler(HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing 3xx loopback bypasses in urllib clients."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _build_direct_opener() -> Any:
    """Builds a urllib opener that ignores HTTP(S)_PROXY environment variables and refuses redirects."""
    return build_opener(ProxyHandler({}), _NoRedirectHandler())


def _is_strict_ascii_header_value(value: str) -> bool:
    return isinstance(value, str) and value.isascii() and SAFE_HEADER_VAL_RE.fullmatch(value) is not None


def _harden_process_dumpable() -> bool:
    """Disables Linux process dumpability (`PR_SET_DUMPABLE=0`) on the gateway sidecar."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return int(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) == 0
    except Exception:  # noqa: BLE001
        return False


def is_strict_loopback_ip(host: str) -> bool:
    """Returns True ONLY for strict loopback IP literals (`127.0.0.1`, `::1`, or `127.x.x.x`)."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return addr.is_loopback


def _format_host_header(hostname: str, port: int) -> str:
    host_label = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    return f"{host_label}:{port}" if port != 443 else host_label


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    return base64.urlsafe_b64decode((encoded + pad).encode("ascii"))


def _toml_quote(value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"TOML string value must not contain newlines or NUL bytes: {value!r}")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def resolve_spiffe_bundle_path(spiffe_dir: Path) -> Path:
    """Resolves the SPIFFE trust bundle file, preferring canonical `svid_bundle.pem` (`SPEC.md:761`)."""
    root = Path(spiffe_dir)
    canonical = root / "svid_bundle.pem"
    if canonical.is_file():
        return canonical
    legacy = root / "bundle.pem"
    if legacy.is_file():
        return legacy
    return canonical


# ---------------------------------------------------------------------------
# 1. Generation-Aware Short-Lived Tab Gateway Token Manager (`codexMode: tab`)
# ---------------------------------------------------------------------------


class TabGatewayTokenError(PermissionError):
    """Refusal raised when a tab-mode gateway session token is missing, invalid, superseded, or expired."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class TabGatewayTokenClaims:
    jti: str
    stream: str
    owner_sub_hash: str
    session_id: str
    scope: str
    human: bool
    iat: int
    exp: int
    generation: int = 0


class TabGatewayTokenManager:
    """Mints and verifies short-lived (`<= 300 s`, `human: false`) broker session tokens for `codexMode: tab`.

    Supports monotonic per-session generation bumps on Reset VM (immediately invalidating pre-reset
    tokens while permitting fresh tokens for the reset session), permanent revocation on session DELETE,
    and automatic pruning of expired revocation records so memory stays bounded.
    """

    def __init__(self, *, signing_key: bytes, stream: str, clock: Callable[[], float] = time.time) -> None:
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) < 32:
            raise ValueError("TabGatewayTokenManager requires >= 32 bytes signing_key")
        clean_stream = stream.strip()
        if not STREAM_NAME_RE.fullmatch(clean_stream):
            raise ValueError(f"invalid stream name {stream!r}")
        self._key = bytes(signing_key)
        self.stream = clean_stream
        self._clock = clock
        self._lock = threading.Lock()
        self._session_generations: dict[str, int] = {}
        self._revoked_sessions: dict[str, float] = {}  # session_id -> revoked_at_ts
        self._revoked_jtis: dict[str, float] = {}  # jti -> expires_at_ts

    def _prune_revocations_locked(self, now: float) -> None:
        session_cutoff = now - float(TAB_TOKEN_MAX_TTL_SECONDS + 60)
        for sid in [k for k, ts in self._revoked_sessions.items() if ts <= session_cutoff]:
            self._revoked_sessions.pop(sid, None)
            self._session_generations.pop(sid, None)
        for jti in [k for k, exp_ts in self._revoked_jtis.items() if now >= exp_ts]:
            self._revoked_jtis.pop(jti, None)

    def bump_session_generation(self, session_id: str) -> int:
        """Advances `session_id`'s token generation on Reset VM (superseding old tokens cleanly)."""
        clean_sid = session_id.strip()
        with self._lock:
            self._prune_revocations_locked(self._clock())
            new_gen = self._session_generations.get(clean_sid, 0) + 1
            self._session_generations[clean_sid] = new_gen
            return new_gen

    def revoke_session(self, session_id: str, *, now: float | None = None) -> None:
        """Permanently revokes `session_id` (used on session DELETE / teardown)."""
        clean_sid = session_id.strip()
        ts = self._clock() if now is None else float(now)
        with self._lock:
            self._prune_revocations_locked(ts)
            self._revoked_sessions[clean_sid] = ts

    def revoke_jti(self, jti: str, *, expires_at: float | None = None, now: float | None = None) -> None:
        ts = self._clock() if now is None else float(now)
        exp_ts = float(expires_at) if expires_at is not None else (ts + float(TAB_TOKEN_MAX_TTL_SECONDS + 60))
        with self._lock:
            self._prune_revocations_locked(ts)
            self._revoked_jtis[jti.strip()] = exp_ts

    def mint_token(
        self,
        *,
        owner_sub_hash: str,
        session_id: str,
        ttl_seconds: int = TAB_TOKEN_MAX_TTL_SECONDS,
        now: float | None = None,
    ) -> tuple[str, int]:
        if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= TAB_TOKEN_MAX_TTL_SECONDS):
            raise ValueError(f"tab gateway token ttl_seconds must be 1..{TAB_TOKEN_MAX_TTL_SECONDS}")
        clean_hash = owner_sub_hash.strip()
        clean_sid = session_id.strip()
        if not OWNER_SUB_HASH_RE.fullmatch(clean_hash):
            raise ValueError("owner_sub_hash must be 12 lowercase hex chars")
        if not SESSION_ID_RE.fullmatch(clean_sid):
            raise ValueError(f"invalid session_id {session_id!r}")
        ts = self._clock() if now is None else float(now)
        with self._lock:
            self._prune_revocations_locked(ts)
            if clean_sid in self._revoked_sessions:
                raise TabGatewayTokenError("session_revoked", "cannot mint token for revoked session")
            gen = self._session_generations.get(clean_sid, 0)
        iat = int(ts)
        exp = iat + ttl_seconds
        payload = {
            "jti": secrets.token_hex(16),
            "stream": self.stream,
            "sub_hash": clean_hash,
            "session_id": clean_sid,
            "gen": gen,
            "scope": TAB_TOKEN_SCOPE,
            "human": False,
            "iat": iat,
            "exp": exp,
        }
        body_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("ascii"))
        sig_b64 = _b64url_encode(
            hmac.new(self._key, f"{TAB_TOKEN_PREFIX}:{body_b64}".encode("ascii"), hashlib.sha256).digest()
        )
        return f"{TAB_TOKEN_PREFIX}.{body_b64}.{sig_b64}", ttl_seconds

    def verify_token(
        self,
        token: str,
        *,
        expected_owner_sub_hash: str | None = None,
        expected_session_id: str | None = None,
        now: float | None = None,
    ) -> TabGatewayTokenClaims:
        if not isinstance(token, str):
            raise TabGatewayTokenError("invalid_token", "token must be a string")
        cleaned = token.strip()
        if not cleaned or not cleaned.isascii():
            raise TabGatewayTokenError("invalid_token", "token must be non-empty ASCII")
        parts = cleaned.split(".")
        if len(parts) != 3 or parts[0] != TAB_TOKEN_PREFIX:
            raise TabGatewayTokenError("invalid_format", "invalid tab gateway token format")
        body_b64, got_sig = parts[1], parts[2]
        expected_sig = _b64url_encode(
            hmac.new(self._key, f"{TAB_TOKEN_PREFIX}:{body_b64}".encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(got_sig.encode("ascii"), expected_sig.encode("ascii")):
            raise TabGatewayTokenError("invalid_signature", "tab gateway token signature mismatch")
        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise TabGatewayTokenError("corrupt_payload", "malformed tab gateway token payload") from exc
        if not isinstance(payload, dict):
            raise TabGatewayTokenError("corrupt_payload", "payload must be an object")

        human_val = payload.get("human")
        if type(human_val) is not bool or human_val is not False:
            raise TabGatewayTokenError("human_token_forbidden", "tab gateway tokens must never carry human=true")
        if payload.get("scope") != TAB_TOKEN_SCOPE:
            raise TabGatewayTokenError("invalid_scope", "unexpected tab gateway token scope")
        if payload.get("stream") != self.stream:
            raise TabGatewayTokenError("stream_mismatch", "tab gateway token belongs to another Stream")

        jti = payload.get("jti")
        sub_hash = payload.get("sub_hash")
        sid = payload.get("session_id")
        gen = payload.get("gen", 0)
        iat = payload.get("iat")
        exp = payload.get("exp")
        if (
            not isinstance(jti, str)
            or not isinstance(sub_hash, str)
            or not OWNER_SUB_HASH_RE.fullmatch(sub_hash)
            or not isinstance(sid, str)
            or not SESSION_ID_RE.fullmatch(sid)
            or type(gen) is not int
            or gen < 0
            or type(iat) is not int
            or type(exp) is not int
        ):
            raise TabGatewayTokenError("incomplete_claims", "missing or malformed claims in tab gateway token")
        if exp <= iat or (exp - iat) > TAB_TOKEN_MAX_TTL_SECONDS:
            raise TabGatewayTokenError("invalid_lifetime", "tab gateway token exceeds 300s cap")

        ts = self._clock() if now is None else float(now)
        if ts >= float(exp):
            raise TabGatewayTokenError("expired", "tab gateway token expired")
        if float(iat) > ts:
            raise TabGatewayTokenError("not_yet_valid", "tab gateway token iat is in the future")

        with self._lock:
            self._prune_revocations_locked(ts)
            if sid in self._revoked_sessions or jti in self._revoked_jtis:
                raise TabGatewayTokenError("revoked", "tab gateway token has been revoked")
            cur_gen = self._session_generations.get(sid, 0)
            if gen != cur_gen:
                raise TabGatewayTokenError("token_superseded", "tab gateway token superseded by VM reset")

        if expected_owner_sub_hash is not None and not hmac.compare_digest(
            sub_hash.encode("utf-8"), expected_owner_sub_hash.encode("utf-8")
        ):
            raise TabGatewayTokenError("owner_mismatch", "tab gateway token owner_sub_hash mismatch")
        if expected_session_id is not None and not hmac.compare_digest(
            sid.encode("utf-8"), expected_session_id.encode("utf-8")
        ):
            raise TabGatewayTokenError("session_mismatch", "tab gateway token session_id mismatch")

        return TabGatewayTokenClaims(
            jti=jti,
            stream=self.stream,
            owner_sub_hash=sub_hash,
            session_id=sid,
            scope=TAB_TOKEN_SCOPE,
            human=False,
            iat=iat,
            exp=exp,
            generation=gen,
        )


# ---------------------------------------------------------------------------
# 2. Zero-Key Agent CLI Config Generator (`codexMode: pod` and `codexMode: tab`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GeneratedAgentConfigs:
    """Generated zero-key TOML configs for `codexMode: pod` or `codexMode: tab`."""

    codex_mode: str
    config_dir_name: str
    config_rel_path: str
    environments_rel_path: str
    config_toml: str
    environments_toml: str
    base_url: str


def generate_airgapped_agent_config() -> str:
    """Generates minimal air-gapped TOML defaults (zero API keys, offline-safe startup)."""
    return "\n".join(
        [
            "# Generated by nexus terminal-workbench (air-gapped defaults, zero API keys)",
            "check_for_update_on_startup = false",
            "",
            "[features]",
            "daemon_auto_start = false",
            "plugins = false",
            "",
        ]
    )


def _write_secure_config_file(target: Path, content: str) -> None:
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink {target}")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with handle:
        handle.write(content)
    os.chmod(target, 0o600)


def _ensure_secure_config_dir(cfg_dir: Path) -> None:
    if os.path.lexists(cfg_dir) and cfg_dir.is_symlink():
        raise ValueError(f"refusing to write config through symlink {cfg_dir}")
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir, 0o700)


def _is_codex_bundled() -> bool:
    for candidate in ("/usr/local/bin/codex", "/opt/nexus-extra-bin/codex"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return True
    return False


def seed_airgapped_codex_config(codex_home_dir: Path, *, overwrite: bool = False) -> Path:
    """Seeds minimal air-gapped `config.toml` under `codex_home_dir` (0700/0600, O_NOFOLLOW)."""
    _ensure_secure_config_dir(codex_home_dir)
    cfg_path = codex_home_dir / "config.toml"
    if os.path.lexists(cfg_path) and cfg_path.is_symlink():
        raise ValueError(f"refusing to write config through symlink {cfg_path}")
    if overwrite or not cfg_path.exists():
        _write_secure_config_file(cfg_path, generate_airgapped_agent_config())
    return cfg_path


def generate_agent_configs(
    *,
    codex_mode: str = "pod",
    route_tier: str = "hosted",
    loopback_port: int = DEFAULT_LOOPBACK_PORT,
    tab_gateway_base_url: str | None = None,
    model: str = DEFAULT_MODEL_NAME,
    workdir: str = "/work",
    token_command: str = "nexus-gateway-token",
    exec_program: str = "nexus-exec",
    config_dir_name: str = DEFAULT_AGENT_CONFIG_DIR_NAME,
    exec_command: Sequence[str] = DEFAULT_AGENT_EXEC_COMMAND,
) -> GeneratedAgentConfigs:
    """Generates exact zero-key TOML configuration files for `pod` (default) or `tab` (opt-in) modes.

    - `pod` mode targets `http://127.0.0.1:<loopback_port>/v1/<route_tier>` directly over loopback
      (the pod's `gateway-bridge` SPIFFE mTLS sidecar handles TLS 1.3 authentication with zero API keys).
    - `tab` mode wires `auth = {command = "nexus-gateway-token"}` (short-lived <=300s broker session
      token validated and stripped by the locked Wisp proxy) and `environments.toml` with
      `program = "nexus-exec"` delegating remote execution/subagents to the caller's Kata pod.
    """
    if codex_mode not in {"pod", "tab"}:
        raise ValueError(f"unsupported codexMode {codex_mode!r}; expected 'pod' or 'tab'")
    if route_tier not in {"hosted", "self-hosted"}:
        raise ValueError(f"unsupported route_tier {route_tier!r}; expected 'hosted' or 'self-hosted'")
    if type(loopback_port) is not int or not (1 <= loopback_port <= 65535):
        raise ValueError(f"loopback_port must be 1..65535, got {loopback_port!r}")
    if not SAFE_MODEL_RE.fullmatch(model):
        raise ValueError(f"invalid model identifier {model!r}")
    if not SAFE_WORK_DIR_RE.fullmatch(workdir) or ".." in workdir.split("/"):
        raise ValueError(f"invalid workdir {workdir!r}")
    if not SAFE_CONFIG_DIR_RE.fullmatch(config_dir_name) or ".." in config_dir_name:
        raise ValueError(f"invalid config_dir_name {config_dir_name!r}")
    if not re.fullmatch(r"^[A-Za-z0-9._/-]{1,128}$", token_command) or ".." in token_command:
        raise ValueError(f"invalid token_command {token_command!r}")
    if not re.fullmatch(r"^[A-Za-z0-9._/-]{1,128}$", exec_program) or ".." in exec_program:
        raise ValueError(f"invalid exec_program {exec_program!r}")
    if not exec_command or any(
        not isinstance(arg, str) or not arg or "\r" in arg or "\n" in arg or "\x00" in arg for arg in exec_command
    ):
        raise ValueError("exec_command must be a non-empty sequence of clean strings")

    config_rel = f"{config_dir_name}/config.toml"
    env_rel = f"{config_dir_name}/environments.toml"

    if codex_mode == "pod":
        base_url = f"http://127.0.0.1:{loopback_port}/v1/{route_tier}"
        config_lines = [
            "# Generated by nexus terminal-workbench (codexMode = pod, zero API keys)",
            "check_for_update_on_startup = false",
            'model_provider = "nexus_gateway"',
            f"model = {_toml_quote(model)}",
            "",
            "[features]",
            "daemon_auto_start = false",
            "plugins = false",
            "",
            "[model_providers.nexus_gateway]",
            'name = "Nexus Core Gateway (Pod SPIFFE Loopback)"',
            f"base_url = {_toml_quote(base_url)}",
            'wire_api = "responses"',
            "requires_openai_auth = false",
            "",
        ]
        env_lines = [
            "# Generated by nexus terminal-workbench (codexMode = pod, local Kata VM execution)",
            "version = 1",
            "",
            "[default]",
            'mode = "pod"',
            f"workdir = {_toml_quote(workdir)}",
            "",
        ]
    else:
        if tab_gateway_base_url is not None:
            cleaned_tab_url = tab_gateway_base_url.strip()
            parsed = urlsplit(cleaned_tab_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError(f"invalid tab_gateway_base_url {tab_gateway_base_url!r}")
            # Strictly restrict tab gateway URL to virtual Wisp `gateway` host or loopback.
            if parsed.hostname != "gateway" and not is_strict_loopback_ip(parsed.hostname):
                raise ValueError(
                    f"tab_gateway_base_url host {parsed.hostname!r} must be virtual 'gateway' or loopback"
                )
            if parsed.username or parsed.password or "@" in parsed.netloc or parsed.query or parsed.fragment:
                raise ValueError("tab_gateway_base_url must not contain credentials, query, or fragment")
            if "\\" in parsed.path or ".." in parsed.path.split("/"):
                raise ValueError("tab_gateway_base_url path must not contain traversal segments")
            base_url = cleaned_tab_url.rstrip("/")
        else:
            base_url = f"http://gateway:8443/v1/{route_tier}"

        quoted_args = ", ".join(_toml_quote(a) for a in ("--stdio", *exec_command))
        config_lines = [
            "# Generated by nexus terminal-workbench (codexMode = tab, short-lived broker token command)",
            "check_for_update_on_startup = false",
            'model_provider = "nexus_gateway"',
            f"model = {_toml_quote(model)}",
            "",
            "[features]",
            "daemon_auto_start = false",
            "plugins = false",
            "",
            "[model_providers.nexus_gateway]",
            'name = "Nexus Core Gateway (Locked Tab Proxy)"',
            f"base_url = {_toml_quote(base_url)}",
            'wire_api = "responses"',
            "requires_openai_auth = false",
            f"auth = {{command = {_toml_quote(token_command)}}}",
            "",
        ]
        env_lines = [
            "# Generated by nexus terminal-workbench (codexMode = tab, remote pod exec over nexus-exec)",
            "version = 1",
            "",
            "[pod]",
            'transport = "stdio"',
            f"program = {_toml_quote(exec_program)}",
            f"args = [{quoted_args}]",
            f"workdir = {_toml_quote(workdir)}",
            "",
        ]

    return GeneratedAgentConfigs(
        codex_mode=codex_mode,
        config_dir_name=config_dir_name,
        config_rel_path=config_rel,
        environments_rel_path=env_rel,
        config_toml="\n".join(config_lines),
        environments_toml="\n".join(env_lines),
        base_url=base_url,
    )


def write_agent_configs(
    home_dir: Path,
    configs: GeneratedAgentConfigs,
    *,
    codex_home_dir: Path | None = None,
    seed_codex_config: bool | None = None,
) -> tuple[Path, Path]:
    """Writes generated zero-key TOML configs under `<home_dir>/<config_dir_name>` (0700/0600, O_NOFOLLOW),
    and mirrors `config.toml` into `~/.codex/config.toml` (and `codex_home_dir` when distinct) whenever
    requested or when `codex` is bundled in the runtime image.
    """
    if not SAFE_CONFIG_DIR_RE.fullmatch(configs.config_dir_name) or ".." in configs.config_dir_name:
        raise ValueError(f"invalid config_dir_name {configs.config_dir_name!r}")
    resolved_home = home_dir.resolve()
    cfg_dir = resolved_home / configs.config_dir_name
    _ensure_secure_config_dir(cfg_dir)

    cfg_path = cfg_dir / "config.toml"
    env_path = cfg_dir / "environments.toml"
    for target, content in ((cfg_path, configs.config_toml), (env_path, configs.environments_toml)):
        _write_secure_config_file(target, content)

    should_seed_codex = seed_codex_config if seed_codex_config is not None else (_is_codex_bundled() or codex_home_dir is not None)
    if should_seed_codex:
        mirror_dirs: list[Path] = []
        if configs.config_dir_name != CODEX_CONFIG_DIR_NAME:
            mirror_dirs.append(resolved_home / CODEX_CONFIG_DIR_NAME)
        if codex_home_dir is not None:
            cand = codex_home_dir
            if os.path.lexists(cand) and cand.is_symlink():
                raise ValueError(f"refusing to write config through symlink {cand}")
            if not any(d == cand for d in mirror_dirs) and cand != cfg_dir:
                mirror_dirs.append(cand)
        for mdir in mirror_dirs:
            _ensure_secure_config_dir(mdir)
            _write_secure_config_file(mdir / "config.toml", configs.config_toml)

    return cfg_path, env_path


# ---------------------------------------------------------------------------
# 3. Rotating SPIFFE X.509-SVID TLS 1.3 Context Reloader
# ---------------------------------------------------------------------------


class SpiffeSvidReloader:
    """Watches read-only `spiffe-helper` SVID cert/key/bundle paths and hot-reloads on mtime/inode change."""

    def __init__(
        self,
        *,
        cert_path: Path,
        key_path: Path,
        trust_bundle_path: Path,
        verify_hostname: bool = True,
    ) -> None:
        self.cert_path = Path(cert_path)
        self.key_path = Path(key_path)
        self.trust_bundle_path = Path(trust_bundle_path)
        self.verify_hostname = verify_hostname
        self._lock = threading.Lock()
        self._fingerprint: tuple[tuple[int, int, int], ...] | None = None
        self._context: ssl.SSLContext | None = None
        self.reload_count: int = 0

    def _stat_fingerprint(self) -> tuple[tuple[int, int, int], ...]:
        parts: list[tuple[int, int, int]] = []
        for path in (self.cert_path, self.key_path, self.trust_bundle_path):
            st = os.stat(path)
            parts.append((st.st_mtime_ns, st.st_ino, st.st_size))
        return tuple(parts)

    def _build_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = self.verify_hostname
        ctx.load_verify_locations(cafile=str(self.trust_bundle_path))
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        return ctx

    def get_ssl_context(self) -> ssl.SSLContext:
        """Returns a TLS 1.3 mTLS SSLContext, reloading atomically whenever SVID files rotate."""
        with self._lock:
            fp = self._stat_fingerprint()
            if self._context is not None and fp == self._fingerprint:
                return self._context
            last_err: Exception | None = None
            for attempt in range(2):
                try:
                    fp = self._stat_fingerprint()
                    ctx = self._build_context()
                    self._context = ctx
                    self._fingerprint = fp
                    self.reload_count += 1
                    return ctx
                except (OSError, ssl.SSLError) as exc:
                    last_err = exc
                    if attempt == 0:
                        time.sleep(0.05)
            raise RuntimeError(f"failed to load SPIFFE X.509-SVID TLS 1.3 context: {last_err}") from last_err


# ---------------------------------------------------------------------------
# 4. Sidecar SPIFFE mTLS Loopback Forwarder (`SpiffeGatewayForwarder`)
# ---------------------------------------------------------------------------


class _ForwarderRequestError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class SpiffeGatewayForwarder:
    """Loopback-only HTTP/1.1 -> TLS 1.3 SPIFFE mTLS forwarder targeting `core.gateway`.

    Strips client-supplied `Authorization`/`X-Api-Key`/identity headers unconditionally, fails closed
    (`503`) if no fresh broker-signed `X-Nexus-Delegated-Actor` (`human: false`) is available,
    enforces an exact path allowlist, offloads SVID reload off the event loop, prevents post-header
    502 stream corruption on SSE responses, and optionally verifies the gateway's SPIFFE URI SAN.
    """

    def __init__(
        self,
        *,
        gateway_url: str,
        svid_cert_path: Path,
        svid_key_path: Path,
        trust_bundle_path: Path,
        delegated_actor_fn: Callable[[], str],
        bind_host: str = DEFAULT_LOOPBACK_HOST,
        bind_port: int = DEFAULT_LOOPBACK_PORT,
        server_hostname: str | None = None,
        verify_hostname: bool | None = None,
        expected_gateway_spiffe_id: str | None = None,
        route_tier: str = "hosted",
        tab_token_manager: TabGatewayTokenManager | None = None,
        expected_owner_sub_hash: str | None = None,
        expected_session_id: str | None = None,
        allowed_paths: frozenset[str] | None = None,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        header_timeout_seconds: float | None = None,
        stream_idle_timeout_seconds: float = DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
        upstream_timeout_seconds: float = DEFAULT_HEADER_TIMEOUT_SECONDS,
        max_body_bytes: int = MAX_FORWARD_BODY_BYTES,
    ) -> None:
        if not is_strict_loopback_ip(bind_host):
            raise ValueError(
                f"SpiffeGatewayForwarder MUST bind strictly to a loopback IP (127.0.0.1 / ::1); refused {bind_host!r}"
            )
        if type(bind_port) is not int or not (0 <= bind_port <= 65535):
            raise ValueError(f"invalid bind_port {bind_port!r}")

        parsed_gw = urlsplit(gateway_url.strip())
        if parsed_gw.scheme != "https" or not parsed_gw.hostname:
            raise ValueError(f"gateway_url must be an https:// URL (TLS 1.3 mTLS required); got {gateway_url!r}")
        if parsed_gw.username or parsed_gw.password or "@" in parsed_gw.netloc or parsed_gw.query or parsed_gw.fragment:
            raise ValueError("gateway_url must not contain credentials, query, or fragment")
        if parsed_gw.path not in ("", "/"):
            raise ValueError("gateway_url must specify origin only (no base path)")

        exp_spiffe = expected_gateway_spiffe_id.strip() if expected_gateway_spiffe_id else None
        if exp_spiffe is not None and not exp_spiffe.startswith("spiffe://"):
            raise ValueError(f"expected_gateway_spiffe_id must start with spiffe://, got {exp_spiffe!r}")
        tier_paths = allowed_paths_for_route_tier(route_tier)
        eff_allowed_paths = frozenset(allowed_paths) if allowed_paths is not None else tier_paths
        # R2-M4: Pure SPIFFE X.509-SVIDs carry URI SANs without DNS SANs; when expected_gateway_spiffe_id
        # is pinned, disable DNS check_hostname while keeping ssl.CERT_REQUIRED + exact URI SAN match.
        eff_verify_hostname = (exp_spiffe is None) if verify_hostname is None else bool(verify_hostname)

        self.bind_host = bind_host
        self.bind_port = bind_port
        self.bound_port = bind_port
        self.gateway_host = parsed_gw.hostname
        self.gateway_port = parsed_gw.port or 443
        self.server_hostname = server_hostname or self.gateway_host
        self.expected_gateway_spiffe_id = exp_spiffe
        self.route_tier = route_tier
        self._delegated_actor_fn = delegated_actor_fn
        self._tab_token_manager = tab_token_manager
        self._expected_owner_sub_hash = expected_owner_sub_hash
        self._expected_session_id = expected_session_id
        self._allowed_paths = eff_allowed_paths
        self._connect_timeout = float(connect_timeout_seconds)
        self._header_timeout = (
            float(header_timeout_seconds) if header_timeout_seconds is not None else float(upstream_timeout_seconds)
        )
        self._stream_idle_timeout = float(stream_idle_timeout_seconds)
        self._max_body_bytes = int(max_body_bytes)

        self._svid_reloader = SpiffeSvidReloader(
            cert_path=svid_cert_path,
            key_path=svid_key_path,
            trust_bundle_path=trust_bundle_path,
            verify_hostname=eff_verify_hostname,
        )
        self._server: asyncio.AbstractServer | None = None

    @property
    def svid_reload_count(self) -> int:
        return self._svid_reloader.reload_count

    @property
    def base_url(self) -> str:
        host_fmt = f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host
        return f"http://{host_fmt}:{self.bound_port}"

    async def validate_svids(self) -> None:
        """Fail-closed startup validation of SPIFFE X.509-SVID materials without binding loopback (R2-H3)."""
        await asyncio.to_thread(self._svid_reloader.get_ssl_context)

    async def start(self) -> None:
        if not is_strict_loopback_ip(self.bind_host):
            raise ValueError(f"refusing non-loopback bind host {self.bind_host!r}")
        # Fail closed at startup if SPIFFE X.509-SVID materials are unreadable or invalid.
        await self.validate_svids()
        self._server = await asyncio.start_server(self._handle_client, self.bind_host, self.bind_port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_json_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        payload: dict[str, Any],
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()

    async def _read_http_request(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[str, str, dict[str, str], bytes] | None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            return None
        if len(raw_head) > MAX_RESPONSE_HEADER_BYTES:
            raise _ForwarderRequestError(431, "request headers too large")
        lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            raise _ForwarderRequestError(400, "malformed HTTP request line")
        method, raw_target = parts[0].upper(), parts[1]

        headers: dict[str, str] = {}
        seen_lower: set[str] = set()
        for line in lines[1:]:
            if ":" not in line:
                raise _ForwarderRequestError(400, "malformed HTTP header")
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            val = v.strip()
            if not kl or not SAFE_HEADER_NAME_RE.fullmatch(kl) or not _is_strict_ascii_header_value(val):
                raise _ForwarderRequestError(400, "invalid or non-ASCII HTTP header")
            if kl == "transfer-encoding":
                raise _ForwarderRequestError(400, "Transfer-Encoding is not supported on loopback forwarder")
            if kl in {"content-length", "authorization", "x-api-key", "host"} and kl in seen_lower:
                raise _ForwarderRequestError(400, f"duplicate header {kl!r} refused")
            seen_lower.add(kl)
            headers[kl] = val

        content_length = 0
        if "content-length" in headers:
            raw_cl = headers["content-length"]
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                raise _ForwarderRequestError(400, "invalid Content-Length")
            content_length = int(raw_cl)
        if content_length < 0 or content_length > self._max_body_bytes:
            raise _ForwarderRequestError(413, "request body exceeds size limit")

        body = b""
        if content_length > 0:
            try:
                body = await asyncio.wait_for(reader.readexactly(content_length), timeout=self._header_timeout)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError) as exc:
                raise _ForwarderRequestError(400, "incomplete request body") from exc

        return method, raw_target, headers, body

    def _validate_target_path(self, raw_target: str) -> str:
        if "?" in raw_target or "#" in raw_target or "\\" in raw_target or "%" in raw_target or ".." in raw_target:
            raise _ForwarderRequestError(403, "gateway path must be an exact allowlisted path without query/traversal")
        if raw_target not in self._allowed_paths:
            if raw_target in HOSTED_GATEWAY_PATHS:
                raise _ForwarderRequestError(
                    403,
                    f"hosted gateway path {raw_target!r} is forbidden for elevated/self-hosted Stream (W10)",
                )
            raise _ForwarderRequestError(404, f"gateway path {raw_target!r} is not allowlisted")
        return raw_target

    def _validate_tab_token_if_required(self, headers: Mapping[str, str]) -> None:
        if self._tab_token_manager is None:
            return
        raw_auth = headers.get("authorization", "")
        if not raw_auth.lower().startswith("bearer "):
            raise _ForwarderRequestError(401, "missing Bearer tab gateway session token")
        token = raw_auth[7:].strip()
        try:
            self._tab_token_manager.verify_token(
                token,
                expected_owner_sub_hash=self._expected_owner_sub_hash,
                expected_session_id=self._expected_session_id,
            )
        except TabGatewayTokenError as exc:
            raise _ForwarderRequestError(401, f"tab gateway token refused: {exc.code}") from exc

    def _build_upstream_headers(self, client_headers: Mapping[str, str], body_len: int) -> list[tuple[str, str]]:
        try:
            delegated_actor = self._delegated_actor_fn().strip()
        except DelegatedActorError as exc:
            raise _ForwarderRequestError(503, f"delegated actor unavailable: {exc.code}") from exc
        if not delegated_actor or not _is_strict_ascii_header_value(delegated_actor):
            raise _ForwarderRequestError(503, "delegated actor provider returned invalid assertion")

        host_hdr = _format_host_header(self.server_hostname, self.gateway_port)
        if not _is_strict_ascii_header_value(host_hdr):
            raise _ForwarderRequestError(500, "invalid upstream gateway Host header")

        upstream: list[tuple[str, str]] = [
            ("Host", host_hdr),
            ("Content-Length", str(body_len)),
            ("Connection", "close"),
            (DELEGATED_ACTOR_HEADER, delegated_actor),
        ]
        has_content_type = False
        for k, v in client_headers.items():
            kl = k.lower()
            if kl in STRIPPED_CLIENT_HEADERS:
                continue
            if kl not in ALLOWED_PASSTHROUGH_HEADERS:
                continue
            if not _is_strict_ascii_header_value(v):
                raise _ForwarderRequestError(400, f"non-ASCII header value for {kl!r} refused")
            if kl == "content-type":
                has_content_type = True
            upstream.append((kl, v))
        if not has_content_type:
            upstream.append(("Content-Type", "application/json"))
        return upstream

    def _verify_gateway_peer_spiffe_san(self, up_writer: asyncio.StreamWriter) -> None:
        if self.expected_gateway_spiffe_id is None:
            return
        ssl_obj = up_writer.get_extra_info("ssl_object")
        peercert = ssl_obj.getpeercert() if ssl_obj is not None else None
        sans = [v for k, v in ((peercert or {}).get("subjectAltName") or ()) if k == "URI"]
        if self.expected_gateway_spiffe_id not in sans:
            raise _ForwarderRequestError(
                502,
                f"gateway peer certificate SAN missing expected SPIFFE ID {self.expected_gateway_spiffe_id!r}",
            )

    async def _forward_to_gateway(
        self,
        *,
        path: str,
        upstream_headers: list[tuple[str, str]],
        body: bytes,
        client_writer: asyncio.StreamWriter,
    ) -> bool:
        """Forwards validated request over TLS 1.3 SPIFFE mTLS. Returns True once response headers were sent."""
        headers_sent = False
        ssl_ctx = await asyncio.to_thread(self._svid_reloader.get_ssl_context)
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(
                self.gateway_host,
                self.gateway_port,
                ssl=ssl_ctx,
                server_hostname=self.server_hostname,
            ),
            timeout=self._connect_timeout,
        )
        try:
            self._verify_gateway_peer_spiffe_san(up_writer)

            header_lines = [f"POST {path} HTTP/1.1"]
            header_lines.extend(f"{k}: {v}" for k, v in upstream_headers)
            raw_req = ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii") + body
            up_writer.write(raw_req)
            await asyncio.wait_for(up_writer.drain(), timeout=self._header_timeout)

            raw_resp_head = await asyncio.wait_for(
                up_reader.readuntil(b"\r\n\r\n"),
                timeout=self._header_timeout,
            )
            if len(raw_resp_head) > MAX_RESPONSE_HEADER_BYTES:
                raise _ForwarderRequestError(502, "upstream gateway headers too large")
            resp_lines = raw_resp_head[:-4].decode("iso-8859-1").split("\r\n")
            if not resp_lines or not _is_strict_ascii_header_value(resp_lines[0]):
                raise _ForwarderRequestError(502, "malformed upstream status line")
            status_line = resp_lines[0]

            parsed_resp_headers: list[tuple[str, str, str]] = []
            is_chunked = False
            resp_content_length: int | None = None
            for line in resp_lines[1:]:
                if ":" not in line:
                    continue
                hk, hv = line.split(":", 1)
                hks = hk.strip()
                hkl = hks.lower()
                hvv = hv.strip()
                if not SAFE_HEADER_NAME_RE.fullmatch(hks) or not _is_strict_ascii_header_value(hvv):
                    continue
                if hkl in {"connection", "keep-alive", "proxy-connection"}:
                    continue
                if hkl == "transfer-encoding" and "chunked" in hvv.lower():
                    is_chunked = True
                if hkl == "content-length" and hvv.isascii() and hvv.isdigit():
                    resp_content_length = int(hvv)
                parsed_resp_headers.append((hks, hkl, hvv))

            out_headers: list[str] = [status_line]
            for hks, hkl, hvv in parsed_resp_headers:
                # Never emit both Transfer-Encoding: chunked and Content-Length (RFC 9112 smuggling guard).
                if is_chunked and hkl == "content-length":
                    continue
                out_headers.append(f"{hks}: {hvv}")
            out_headers.append("Connection: close")
            head_bytes = ("\r\n".join(out_headers) + "\r\n\r\n").encode("ascii")

            client_writer.write(head_bytes)
            await client_writer.drain()
            headers_sent = True

            # R2-M2: Once response headers have been flushed to client_writer, NEVER let any
            # mid-stream exception (including ssl.SSLError, OSError, TimeoutError) propagate to
            # callers where a second `HTTP/1.1 502` could be injected into an active SSE stream.
            try:
                if is_chunked:
                    while True:
                        chunk_hdr = await asyncio.wait_for(
                            up_reader.readuntil(b"\n"), timeout=self._stream_idle_timeout
                        )
                        if not chunk_hdr or len(chunk_hdr) > MAX_CHUNK_HEADER_LINE_BYTES:
                            break
                        size_str = chunk_hdr.split(b";", 1)[0].strip()
                        if not size_str or not size_str.isascii():
                            break
                        try:
                            chunk_size = int(size_str, 16)
                        except ValueError:
                            break
                        if chunk_size < 0 or chunk_size > self._max_body_bytes:
                            break
                        client_writer.write(chunk_hdr)
                        if chunk_size == 0:
                            trailer_bytes = 0
                            for _ in range(MAX_CHUNK_TRAILER_LINES):
                                trailer = await asyncio.wait_for(
                                    up_reader.readuntil(b"\n"), timeout=self._stream_idle_timeout
                                )
                                trailer_bytes += len(trailer)
                                if trailer_bytes > MAX_CHUNK_TRAILER_BYTES:
                                    break
                                client_writer.write(trailer)
                                if trailer in (b"\r\n", b"\n"):
                                    break
                            await client_writer.drain()
                            break
                        chunk_data = await asyncio.wait_for(
                            up_reader.readexactly(chunk_size + 2), timeout=self._stream_idle_timeout
                        )
                        client_writer.write(chunk_data)
                        await client_writer.drain()
                elif resp_content_length is not None:
                    remaining = resp_content_length
                    while remaining > 0:
                        piece = await asyncio.wait_for(
                            up_reader.read(min(65536, remaining)), timeout=self._stream_idle_timeout
                        )
                        if not piece:
                            break
                        remaining -= len(piece)
                        client_writer.write(piece)
                        await client_writer.drain()
                else:
                    while True:
                        piece = await asyncio.wait_for(up_reader.read(65536), timeout=self._stream_idle_timeout)
                        if not piece:
                            break
                        client_writer.write(piece)
                        await client_writer.drain()
            except (
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                asyncio.TimeoutError,
                ConnectionError,
                ssl.SSLError,
                OSError,
            ):
                return True
            return headers_sent
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def forward_validated_request_to_writer(
        self,
        *,
        path: str,
        client_headers: Mapping[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Forwards a broker-validated request (used by `GatewayControlServer` for `codexMode: tab`)."""
        headers_sent = False
        try:
            validated_path = self._validate_target_path(path)
            upstream_headers = self._build_upstream_headers(client_headers, len(body))
            headers_sent = await self._forward_to_gateway(
                path=validated_path,
                upstream_headers=upstream_headers,
                body=body,
                client_writer=writer,
            )
        except _ForwarderRequestError as exc:
            if not headers_sent:
                reason = {
                    400: "Bad Request",
                    401: "Unauthorized",
                    403: "Forbidden",
                    404: "Not Found",
                    502: "Bad Gateway",
                    503: "Service Unavailable",
                }.get(exc.status, "Error")
                try:
                    await self._send_json_response(writer, exc.status, reason, {"error": exc.message})
                except ConnectionError:
                    pass
        except (
            OSError,
            ssl.SSLError,
            asyncio.TimeoutError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            RuntimeError,
        ) as exc:
            if not headers_sent:
                try:
                    await self._send_json_response(
                        writer,
                        502,
                        "Bad Gateway",
                        {"error": f"upstream SPIFFE gateway error: {type(exc).__name__}"},
                    )
                except ConnectionError:
                    pass

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                req = await self._read_http_request(reader)
            except _ForwarderRequestError as exc:
                await self._send_json_response(writer, exc.status, "Error", {"error": exc.message})
                return
            if req is None:
                return
            method, raw_target, headers, body = req

            if method == "GET" and raw_target == "/healthz":
                await self._send_json_response(
                    writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "mode": "tab" if self._tab_token_manager is not None else "pod",
                        "svid_reloads": self.svid_reload_count,
                    },
                )
                return

            if method != "POST":
                await self._send_json_response(writer, 405, "Method Not Allowed", {"error": "only POST is permitted"})
                return

            headers_sent = False
            try:
                path = self._validate_target_path(raw_target)
                self._validate_tab_token_if_required(headers)
                upstream_headers = self._build_upstream_headers(headers, len(body))
            except _ForwarderRequestError as exc:
                reason = {
                    400: "Bad Request",
                    401: "Unauthorized",
                    403: "Forbidden",
                    404: "Not Found",
                    503: "Service Unavailable",
                }.get(exc.status, "Error")
                await self._send_json_response(writer, exc.status, reason, {"error": exc.message})
                return

            try:
                headers_sent = await self._forward_to_gateway(
                    path=path,
                    upstream_headers=upstream_headers,
                    body=body,
                    client_writer=writer,
                )
            except _ForwarderRequestError as exc:
                if not headers_sent:
                    reason = {502: "Bad Gateway", 503: "Service Unavailable"}.get(exc.status, "Error")
                    try:
                        await self._send_json_response(writer, exc.status, reason, {"error": exc.message})
                    except ConnectionError:
                        pass
            except (
                OSError,
                ssl.SSLError,
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                RuntimeError,
            ) as exc:
                if not headers_sent:
                    try:
                        await self._send_json_response(
                            writer,
                            502,
                            "Bad Gateway",
                            {"error": f"upstream SPIFFE gateway error: {type(exc).__name__}"},
                        )
                    except ConnectionError:
                        pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
# 4b. Sidecar Broker-Authenticated Control Server (`GatewayControlServer`)
# ---------------------------------------------------------------------------


def compute_gateway_control_signature(
    control_secret: str,
    timestamp: str,
    nonce: str,
    session_id: str,
    owner_sub_hash: str,
    path: str,
    body_bytes: bytes,
) -> str:
    """Computes per-pod HMAC-SHA256 authenticating broker -> `gateway-bridge` control requests."""
    body_sha256 = hashlib.sha256(body_bytes).hexdigest()
    msg = f"gwctrl:{timestamp}:{nonce}:{session_id}:{owner_sub_hash}:{path}:{body_sha256}".encode("utf-8")
    return hmac.new(control_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class GatewayControlServer:
    """Per-pod authenticated control listener inside `gateway-bridge` sidecar (port 18081).

    Receives broker-pushed `X-Nexus-Delegated-Actor` (`human: false`) assertions so signing keys
    NEVER enter the session pod, and (strictly when `codex_mode == "tab"`) relays validated,
    `Authorization`-stripped tab gateway requests over the pod's SPIFFE mTLS forwarder.
    """

    def __init__(
        self,
        *,
        forwarder: SpiffeGatewayForwarder,
        actor_holder: CachedDelegatedActorHolder,
        control_secret: str,
        codex_mode: str = "pod",
        bind_host: str = "0.0.0.0",
        bind_port: int = DEFAULT_CONTROL_PORT,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not control_secret or len(control_secret) < 32:
            raise ValueError("GatewayControlServer requires control_secret >= 32 chars")
        if codex_mode not in {"pod", "tab"}:
            raise ValueError(f"unsupported codex_mode {codex_mode!r}")
        self.forwarder = forwarder
        self.actor_holder = actor_holder
        self._secret = control_secret
        self.codex_mode = codex_mode
        self.bind_host = bind_host
        self.bind_port = int(bind_port)
        self.bound_port = int(bind_port)
        self._clock = clock
        self._seen_nonces: dict[str, float] = {}
        self._latched_owner: str | None = None
        self._latched_session_id: str | None = None
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_connection, self.bind_host, self.bind_port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _precheck_auth_headers(self, headers: Mapping[str, str]) -> tuple[str, str, str, str, str]:
        """Validates required auth headers and clock skew BEFORE reading a potentially large POST body (R2-M3)."""
        ts_str = headers.get("x-nexus-gw-timestamp", "")
        nonce = headers.get("x-nexus-gw-nonce", "")
        sig = headers.get("x-nexus-gw-signature", "")
        sid = headers.get("x-nexus-session-id", "")
        owner = headers.get("x-nexus-owner-hash", "")
        if not (ts_str and nonce and sig and sid and owner):
            raise _ForwarderRequestError(401, "missing gateway control auth headers")
        if not TIMESTAMP_RE.fullmatch(ts_str) or not NONCE_RE.fullmatch(nonce):
            raise _ForwarderRequestError(401, "invalid timestamp or nonce format")
        if not SESSION_ID_RE.fullmatch(sid) or not OWNER_SUB_HASH_RE.fullmatch(owner):
            raise _ForwarderRequestError(400, "invalid session_id or owner_sub_hash")
        now = self._clock()
        if abs(now - float(int(ts_str))) > MAX_CONTROL_CLOCK_SKEW_SECONDS:
            raise _ForwarderRequestError(401, "control request timestamp outside skew window")
        return ts_str, nonce, sig, sid, owner

    def _verify_auth(self, headers: Mapping[str, str], path: str, body: bytes) -> tuple[str, str]:
        ts_str, nonce, sig, sid, owner = self._precheck_auth_headers(headers)
        now = self._clock()

        expected_sig = compute_gateway_control_signature(self._secret, ts_str, nonce, sid, owner, path, body)
        if not hmac.compare_digest(sig.lower().encode("ascii"), expected_sig.lower().encode("ascii")):
            raise _ForwarderRequestError(401, "invalid gateway control HMAC signature")

        cutoff = now - (MAX_CONTROL_CLOCK_SKEW_SECONDS * 2.0)
        for old_n in [k for k, v in self._seen_nonces.items() if v < cutoff]:
            self._seen_nonces.pop(old_n, None)
        if nonce in self._seen_nonces:
            raise _ForwarderRequestError(401, "replayed gateway control nonce")
        if len(self._seen_nonces) >= 4096:
            oldest = min(self._seen_nonces, key=lambda k: self._seen_nonces[k])
            self._seen_nonces.pop(oldest, None)
        self._seen_nonces[nonce] = now

        if self._latched_owner is not None:
            if not hmac.compare_digest(
                self._latched_owner.encode("utf-8"), owner.encode("utf-8")
            ) or not hmac.compare_digest((self._latched_session_id or "").encode("utf-8"), sid.encode("utf-8")):
                raise _ForwarderRequestError(403, "gateway control plane latched to another owner/session")
        else:
            self._latched_owner = owner
            self._latched_session_id = sid
        return sid, owner

    async def _send_json(self, writer: asyncio.StreamWriter, status: int, payload: dict[str, Any]) -> None:
        reason = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            413: "Payload Too Large",
            431: "Request Header Fields Too Large",
        }.get(status, "Error")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
                return
            if len(raw_head) > MAX_RESPONSE_HEADER_BYTES:
                await self._send_json(writer, 431, {"error": "request headers too large"})
                return
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                await self._send_json(writer, 400, {"error": "malformed request line"})
                return
            method, raw_target = parts[0].upper(), parts[1]
            if "?" in raw_target or "#" in raw_target:
                await self._send_json(writer, 400, {"error": "query string refused on control endpoint"})
                return
            path = raw_target
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" not in line:
                    await self._send_json(writer, 400, {"error": "malformed header"})
                    return
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl == "transfer-encoding":
                    await self._send_json(writer, 400, {"error": "transfer-encoding refused"})
                    return
                if (
                    kl
                    in {
                        "content-length",
                        "x-nexus-gw-timestamp",
                        "x-nexus-gw-nonce",
                        "x-nexus-gw-signature",
                        "x-nexus-session-id",
                        "x-nexus-owner-hash",
                    }
                    and kl in headers
                ):
                    await self._send_json(writer, 400, {"error": f"duplicate header {kl} refused"})
                    return
                headers[kl] = v.strip()

            if method == "GET" and path == "/healthz":
                await self._send_json(
                    writer,
                    200,
                    {
                        "status": "ok",
                        "codex_mode": self.codex_mode,
                        "route_tier": self.forwarder.route_tier,
                        "loopback_active": self.forwarder._server is not None,
                        "has_assertion": self.actor_holder.has_fresh_assertion,
                        "svid_reloads": self.forwarder.svid_reload_count,
                    },
                )
                return

            if method != "POST":
                await self._send_json(writer, 405, {"error": "only POST permitted"})
                return

            # R2-M3: Pre-validate required auth headers & timestamp skew BEFORE reading POST body.
            try:
                self._precheck_auth_headers(headers)
            except _ForwarderRequestError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message})
                return

            raw_cl = headers.get("content-length", "0")
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                await self._send_json(writer, 400, {"error": "invalid content-length"})
                return
            cl = int(raw_cl)
            max_allowed = MAX_CONTROL_PROXY_ENVELOPE_BYTES if path == "/_control/proxy" else 16384
            if cl > max_allowed:
                await self._send_json(writer, 413, {"error": "body too large"})
                return
            body = await asyncio.wait_for(reader.readexactly(cl), timeout=15.0) if cl > 0 else b""

            try:
                sid, owner = self._verify_auth(headers, path, body)
            except _ForwarderRequestError as exc:
                await self._send_json(writer, exc.status, {"error": exc.message})
                return

            if path == "/_control/delegated-actor":
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                    if not isinstance(data, dict):
                        raise ValueError("JSON object required")
                    assertion = str(data.get("assertion") or "")
                    raw_exp = data.get("exp")
                    exp_ts = raw_exp if type(raw_exp) is int else None
                    cached_exp = self.actor_holder.update(
                        assertion,
                        owner_sub_hash=owner,
                        session_id=sid,
                        exp_ts=exp_ts,
                    )
                except DelegatedActorError as exc:
                    status_code = 403 if exc.code == "session_latch_mismatch" else 400
                    await self._send_json(writer, status_code, {"error": exc.code, "message": exc.message})
                    return
                except Exception:  # noqa: BLE001
                    await self._send_json(writer, 400, {"error": "invalid_payload"})
                    return
                await self._send_json(writer, 200, {"ok": True, "exp": cached_exp})
                return

            if path == "/_control/proxy":
                if self.codex_mode != "tab":
                    await self._send_json(writer, 403, {"error": "tab proxy relay is disabled in pod mode"})
                    return
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                    if not isinstance(data, dict):
                        raise ValueError("JSON object required")
                    target_path = str(data.get("path") or "")
                    raw_hdrs = data.get("headers") if isinstance(data.get("headers"), dict) else {}
                    clean_hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
                    raw_body = base64.b64decode(str(data.get("body_b64") or ""), validate=True)
                except Exception:  # noqa: BLE001
                    await self._send_json(writer, 400, {"error": "invalid proxy payload"})
                    return
                if len(raw_body) > self.forwarder._max_body_bytes:
                    await self._send_json(writer, 413, {"error": "decoded proxy body exceeds size limit"})
                    return
                await self.forwarder.forward_validated_request_to_writer(
                    path=target_path,
                    client_headers=clean_hdrs,
                    body=raw_body,
                    writer=writer,
                )
                return

            await self._send_json(writer, 404, {"error": "not found"})
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
# 5. Zero-Secret Fail-Safe `gateway-systemone` Routing Judge Client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JudgeAuditRecord:
    """Zero-secret, zero-PII audit record emitted for every routing judge evaluation."""

    timestamp_utc: str
    stream: str
    sub_hash: str
    command_head: str
    command_sha256_prefix: str
    cache_key: str
    target: str
    p_tab: float | None
    degraded: bool
    cacheable: bool
    reason: str
    http_status: int | None
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "stream": self.stream,
            "sub_hash": self.sub_hash,
            "command_head": self.command_head,
            "command_sha256_prefix": self.command_sha256_prefix,
            "cache_key": self.cache_key,
            "target": self.target,
            "p_tab": self.p_tab,
            "degraded": self.degraded,
            "cacheable": self.cacheable,
            "reason": self.reason,
            "http_status": self.http_status,
            "latency_ms": self.latency_ms,
        }


@dataclass(frozen=True)
class JudgeDecision:
    """Result of `query_systemone_judge`; degrades fail-safe to `'pod'` on any failure."""

    target: str  # "tab" | "pod"
    p_tab: float | None
    degraded: bool
    cacheable: bool
    reason: str
    http_status: int | None
    audit_record: JudgeAuditRecord
    cache_key: str = ""


class RoutingVerdictCache:
    """In-memory verdict cache that strictly refuses to store degraded or non-cacheable decisions."""

    def __init__(self, *, max_entries: int = 1024) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: dict[str, str] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._entries.get(key)

    def put_if_cacheable(self, key: str, decision: JudgeDecision) -> bool:
        """Stores ONLY decisive, non-degraded verdicts (`cacheable=True and not degraded`)."""
        if decision.degraded or not decision.cacheable:
            return False
        if decision.target not in {"tab", "pod"}:
            return False
        with self._lock:
            if len(self._entries) >= self._max_entries and key not in self._entries:
                oldest_key = next(iter(self._entries))
                self._entries.pop(oldest_key, None)
            self._entries[key] = decision.target
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def _extract_command_head(command: str) -> str:
    """Extracts only the basename of the leading executable token (skipping inline ENV=val assignments)."""
    tokens = command.strip().split()
    for tok in tokens:
        if ENV_ASSIGN_TOKEN_RE.fullmatch(tok):
            continue
        head = tok.rsplit("/", 1)[-1]
        cleaned = re.sub(r"[^A-Za-z0-9._+-]", "", head)[:64]
        return cleaned or "<unknown>"
    return "<empty>"


SUBCOMMAND_BEARING_COMMANDS: frozenset[str] = frozenset(
    {
        "git",
        "cargo",
        "kubectl",
        "helm",
        "npm",
        "npx",
        "pnpm",
        "yarn",
        "pip",
        "pip3",
        "uv",
        "poetry",
        "go",
        "make",
        "docker",
        "podman",
        "apk",
        "apt",
        "apt-get",
        "dnf",
        "yum",
        "systemctl",
        "nix",
        "gh",
        "glab",
        "terraform",
        "tofu",
        "rustup",
    }
)


def summarize_command_shape(command: str) -> dict[str, Any]:
    """Extracts a strictly zero-secret structural shape of `command` (never raw arguments or secret values)."""
    raw = command.strip()
    tokens = raw.split()
    idx = 0
    has_env_prefix = False
    while idx < len(tokens) and ENV_ASSIGN_TOKEN_RE.fullmatch(tokens[idx]):
        has_env_prefix = True
        idx += 1

    if idx >= len(tokens):
        cmd_head = "<empty>"
        rest: list[str] = []
    else:
        raw_head = tokens[idx].rsplit("/", 1)[-1]
        cmd_head = re.sub(r"[^A-Za-z0-9._+-]", "", raw_head)[:64] or "<unknown>"
        rest = tokens[idx + 1 :]

    # R2-M6: Extract subcommand ONLY for known subcommand-bearing CLIs (never leaking `echo <secret>`!).
    subcommand: str | None = None
    if rest and cmd_head.lower() in SUBCOMMAND_BEARING_COMMANDS:
        first_arg = rest[0]
        if not first_arg.startswith("-") and SAFE_SUBCOMMAND_RE.fullmatch(first_arg):
            subcommand = first_arg

    has_pipe = "|" in raw
    has_redirect = ">" in raw or "<" in raw
    has_chain = "&&" in raw or "||" in raw or ";" in raw
    return {
        "command_head": cmd_head,
        "subcommand": subcommand,
        "arg_count": min(len(rest), 64),
        "has_env_prefix": has_env_prefix,
        "has_pipe": has_pipe,
        "has_redirect": has_redirect,
        "has_chain": has_chain,
    }


def compute_routing_cache_key(command: str, shape: Mapping[str, Any] | None = None) -> str:
    """Computes a collision-safe verdict cache key (`<head>:<subcommand>` or `<head>:sha256:<digest>`)."""
    info = shape if shape is not None else summarize_command_shape(command)
    head = str(info["command_head"])
    sub = info.get("subcommand")
    arg_count = int(info.get("arg_count", 0))
    complex_shell = bool(info.get("has_pipe") or info.get("has_redirect") or info.get("has_chain") or info.get("has_env_prefix"))
    if not complex_shell and isinstance(sub, str) and arg_count == 1:
        return f"{head}:{sub}"
    if not complex_shell and arg_count == 0:
        return f"{head}:"
    digest = hashlib.sha256(command.strip().encode("utf-8")).hexdigest()[:16]
    if isinstance(sub, str):
        return f"{head}:{sub}:{digest}"
    return f"{head}:{digest}"


def _is_elevated_for_hosted_endpoint(
    stream_data_class: str,
    hosted_model_clearance: str | None,
    data_classes: Sequence[str] | None,
) -> bool:
    """Returns True (fail-closed) when `stream_data_class` exceeds hosted clearance (`W10`)."""
    s_class = stream_data_class.strip()
    if not s_class:
        return True
    ordered = tuple(str(c).strip() for c in (data_classes or ("public", "normal", "confidential")) if str(c).strip())
    if not ordered or s_class not in ordered:
        return True
    if hosted_model_clearance is not None and str(hosted_model_clearance).strip():
        clearance = str(hosted_model_clearance).strip()
        if clearance not in ordered:
            return True
        return ordered.index(s_class) > ordered.index(clearance)
    return s_class not in STANDALONE_HOSTED_CLEARANCE_ALLOWLIST


def _parse_systemone_p_tab(data: Any) -> float | None:
    """Normalizes a SystemOne JSON response into a finite probability `p_tab` in `[0.0, 1.0]`."""
    if not isinstance(data, dict):
        return None

    def _valid_prob(val: Any) -> float | None:
        if type(val) is bool or not isinstance(val, (int, float)):
            return None
        fval = float(val)
        if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
            return None
        return fval

    for container_key in ("scores", "probabilities"):
        mapping = data.get(container_key)
        if isinstance(mapping, dict) and "tab" in mapping:
            p_tab = _valid_prob(mapping.get("tab"))
            if p_tab is None:
                return None
            if "pod" in mapping:
                p_pod = _valid_prob(mapping.get("pod"))
                if p_pod is None or abs((p_tab + p_pod) - 1.0) > 0.05:
                    return None
            return p_tab

    for direct_key in ("p_tab", "tab_probability", "tab_score"):
        if direct_key in data:
            return _valid_prob(data.get(direct_key))

    label: str | None = None
    for lbl_key in ("decision", "route", "target", "label"):
        raw_lbl = data.get(lbl_key)
        if isinstance(raw_lbl, str):
            label = raw_lbl.strip().lower()
            break
    if label is not None:
        conf = _valid_prob(data.get("confidence", data.get("score")))
        if conf is None:
            return None
        if label == "tab":
            return conf
        if label == "pod":
            return 1.0 - conf
        return None

    if "score" in data:
        return _valid_prob(data.get("score"))

    return None


def evaluate_systemone_thresholds(p_tab: float) -> tuple[str, bool, str]:
    """Applies the exact `0.7` / `0.3` routing decision table matching tabsplit."""
    if p_tab >= SYSTEMONE_TAB_THRESHOLD:
        return "tab", True, "threshold_tab"
    if p_tab <= SYSTEMONE_POD_THRESHOLD:
        return "pod", True, "threshold_pod"
    return "pod", False, "ambiguous_band_fallback_pod"


def query_systemone_judge(
    command: str,
    *,
    endpoint_url: str = f"http://{DEFAULT_LOOPBACK_HOST}:{DEFAULT_LOOPBACK_PORT}/v1/hosted/systemone",
    routing_judge_mode: str = "gateway-systemone",
    stream: str = "workbench",
    sub_hash: str = "unknown",
    stream_data_class: str | None = None,
    hosted_model_clearance: str | None = None,
    data_classes: Sequence[str] | None = None,
    timeout_seconds: float = 2.0,
    audit_sink: Callable[[JudgeAuditRecord], None] | None = None,
    cache: RoutingVerdictCache | None = None,
    extra_headers: Mapping[str, str] | None = None,
) -> JudgeDecision:
    """Calls `core.gateway`'s SystemOne endpoint (zero raw args/secrets, zero proxies/redirects) with
    unconditional fail-safe to `'pod'`.

    Never raises on disabled mode, elevated `W10` dataClass refusal, HTTP 404/502/503/5xx, network
    errors, timeouts, redirects, or malformed payloads, and NEVER caches failed or degraded lookups.
    """
    t0 = time.perf_counter()
    shape = summarize_command_shape(command)
    cmd_head = str(shape["command_head"])
    cmd_digest = hashlib.sha256(command.encode("utf-8")).hexdigest()[:16]
    cache_key = compute_routing_cache_key(command, shape)

    def _finish(
        *,
        target: str,
        p_tab: float | None,
        degraded: bool,
        cacheable: bool,
        reason: str,
        http_status: int | None,
    ) -> JudgeDecision:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        audit = JudgeAuditRecord(
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            stream=stream,
            sub_hash=sub_hash,
            command_head=cmd_head,
            command_sha256_prefix=cmd_digest,
            cache_key=cache_key,
            target=target,
            p_tab=p_tab,
            degraded=degraded,
            cacheable=cacheable,
            reason=reason,
            http_status=http_status,
            latency_ms=latency_ms,
        )
        decision = JudgeDecision(
            target=target,
            p_tab=p_tab,
            degraded=degraded,
            cacheable=cacheable,
            reason=reason,
            http_status=http_status,
            audit_record=audit,
            cache_key=cache_key,
        )
        if cache is not None:
            cache.put_if_cacheable(cache_key, decision)
        if audit_sink is not None:
            audit_sink(audit)
        return decision

    if routing_judge_mode != "gateway-systemone":
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="systemone_disabled",
            http_status=None,
        )

    parsed_ep = urlsplit(endpoint_url.strip())
    if parsed_ep.scheme not in {"http", "https"} or not parsed_ep.hostname:
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="invalid_endpoint_url",
            http_status=None,
        )
    if not is_strict_loopback_ip(parsed_ep.hostname):
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="non_loopback_endpoint_refused",
            http_status=None,
        )

    # R2-M6 / W10 clearance guard: elevated/confidential OR undeclared dataClass Streams NEVER
    # send routing queries to /v1/hosted/* (fail-closed when stream_data_class is omitted/None).
    if parsed_ep.path.startswith("/v1/hosted/") and _is_elevated_for_hosted_endpoint(
        stream_data_class or "", hosted_model_clearance, data_classes
    ):
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="hosted_clearance_exceeded_fallback_pod",
            http_status=None,
        )

    # Strictly zero-secret structural payload (NEVER sends raw command arguments, flags, or env values).
    req_payload = json.dumps(
        {
            "command_head": shape["command_head"],
            "subcommand": shape["subcommand"],
            "arg_count": shape["arg_count"],
            "has_env_prefix": shape["has_env_prefix"],
            "has_pipe": shape["has_pipe"],
            "has_redirect": shape["has_redirect"],
            "has_chain": shape["has_chain"],
            "choices": ["tab", "pod"],
        },
        separators=(",", ":"),
    ).encode("utf-8")

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if extra_headers:
        for hk, hv in extra_headers.items():
            hks = str(hk).strip()
            hvs = str(hv).strip()
            if hks.lower() in STRIPPED_CLIENT_HEADERS:
                continue
            if not SAFE_HEADER_NAME_RE.fullmatch(hks) or not _is_strict_ascii_header_value(hvs):
                continue
            headers[hks] = hvs

    req = Request(endpoint_url.strip(), data=req_payload, headers=headers, method="POST")
    opener = _build_direct_opener()
    try:
        with opener.open(req, timeout=float(timeout_seconds)) as resp:
            status_code = int(resp.status)
            raw_body = resp.read(65536)
    except HTTPError as err:
        code = int(err.code)
        try:
            err.close()
        except Exception:  # noqa: BLE001
            pass
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason=f"systemone_http_{code}",
            http_status=code,
        )
    except (URLError, TimeoutError, OSError):
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="systemone_unreachable_or_timeout",
            http_status=None,
        )

    if status_code != 200:
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason=f"systemone_http_{status_code}",
            http_status=status_code,
        )

    try:
        parsed_body = json.loads(raw_body.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="systemone_invalid_json",
            http_status=status_code,
        )

    p_tab = _parse_systemone_p_tab(parsed_body)
    if p_tab is None:
        return _finish(
            target="pod",
            p_tab=None,
            degraded=True,
            cacheable=False,
            reason="systemone_malformed_score",
            http_status=status_code,
        )

    target, cacheable, reason = evaluate_systemone_thresholds(p_tab)
    return _finish(
        target=target,
        p_tab=p_tab,
        degraded=False,
        cacheable=cacheable,
        reason=reason,
        http_status=status_code,
    )


# ---------------------------------------------------------------------------
# 6. Dedicated Sidecar CLI Entrypoint (`gateway-bridge` container, UID 65533)
# ---------------------------------------------------------------------------


def _load_control_secret(args: argparse.Namespace) -> str:
    if args.control_secret_file:
        return Path(args.control_secret_file).read_text(encoding="utf-8").strip()
    return os.environ.pop("NEXUS_GATEWAY_CONTROL_SECRET", "").strip()


async def _run_sidecar_cli(args: argparse.Namespace) -> int:
    _harden_process_dumpable()
    secret = _load_control_secret(args)
    if not secret or len(secret) < 32:
        print("error: --control-secret-file (or NEXUS_GATEWAY_CONTROL_SECRET) >= 32 chars required", file=sys.stderr)
        return 2
    spiffe_dir = Path(args.spiffe_dir)
    bundle_path = resolve_spiffe_bundle_path(spiffe_dir)
    holder = CachedDelegatedActorHolder()
    forwarder = SpiffeGatewayForwarder(
        gateway_url=args.gateway_url,
        svid_cert_path=spiffe_dir / "svid.pem",
        svid_key_path=spiffe_dir / "svid_key.pem",
        trust_bundle_path=bundle_path,
        delegated_actor_fn=holder.get_assertion,
        bind_host=args.loopback_host,
        bind_port=args.loopback_port,
        server_hostname=args.server_hostname or None,
        expected_gateway_spiffe_id=args.expected_gateway_spiffe_id or None,
        route_tier=args.route_tier,
    )
    control = GatewayControlServer(
        forwarder=forwarder,
        actor_holder=holder,
        control_secret=secret,
        codex_mode=args.codex_mode,
        bind_host=args.control_host,
        bind_port=args.control_port,
    )
    # R2-H3: In `codexMode: tab`, NEVER open an unauthenticated loopback forwarder on 127.0.0.1:18080!
    # Validate SPIFFE SVIDs fail-closed at startup and serve tab traffic strictly via HMAC `/_control/proxy`.
    if args.codex_mode == "pod":
        await forwarder.start()
    else:
        await forwarder.validate_svids()
    try:
        await control.start()
    except Exception:
        await forwarder.shutdown()
        raise

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    print(
        json.dumps(
            {
                "event": "gateway_bridge_ready",
                "loopback_host": forwarder.bind_host if args.codex_mode == "pod" else "",
                "loopback_port": forwarder.bound_port if args.codex_mode == "pod" else 0,
                "control_host": control.bind_host,
                "control_port": control.bound_port,
                "codex_mode": args.codex_mode,
                "route_tier": args.route_tier,
            }
        ),
        flush=True,
    )
    try:
        await stop_event.wait()
    finally:
        await control.shutdown()
        await forwarder.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated pod-side SPIFFE mTLS Responses gateway bridge sidecar.")
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--spiffe-dir", required=True)
    parser.add_argument("--loopback-host", default=DEFAULT_LOOPBACK_HOST)
    parser.add_argument("--loopback-port", type=int, default=DEFAULT_LOOPBACK_PORT)
    parser.add_argument("--control-host", default="0.0.0.0")
    parser.add_argument("--control-port", type=int, default=DEFAULT_CONTROL_PORT)
    parser.add_argument("--control-secret-file", default=os.environ.get("NEXUS_GATEWAY_CONTROL_SECRET_FILE") or None)
    parser.add_argument("--server-hostname", default=os.environ.get("NEXUS_GATEWAY_SERVER_HOSTNAME") or None)
    parser.add_argument(
        "--expected-gateway-spiffe-id",
        default=os.environ.get("NEXUS_EXPECTED_GATEWAY_SPIFFE_ID") or None,
    )
    parser.add_argument(
        "--agent-mode",
        dest="codex_mode",
        choices=("pod", "tab"),
        default=os.environ.get("NEXUS_CODEX_MODE", "pod"),
    )
    parser.add_argument(
        "--route-tier",
        choices=("hosted", "self-hosted"),
        default=os.environ.get("NEXUS_ROUTE_TIER", "hosted"),
    )
    args = parser.parse_args(argv)
    return asyncio.run(_run_sidecar_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
