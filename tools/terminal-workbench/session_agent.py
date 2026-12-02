#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Per-pod PTY/tmux session agent (runs inside each isolated Kata session pod on port 7682).

Security invariants:
  - Runs with zero Kubernetes API privileges (`automountServiceAccountToken: false`).
  - NEVER mounts `csi.spiffe.io` or reads SPIFFE SVID private keys in cluster pods; those are
    isolated in dedicated `spiffe-svid-*` and `gateway-bridge` sidecar containers (UID 65533).
  - Loads its unique per-pod shared secret from a read-only Secret volume (`--secret-file`,
    mounted `0440` `root:65532` under kubelet `fsGroup: 65532`).
  - On Linux, invokes `prctl(PR_SET_DUMPABLE, 0)` before spawning any user shell so same-UID child
    processes cannot read `/proc/1/{environ,mem}` or `ptrace` the agent process, and installs a
    `SIGCHLD` reaper so PID 1 never accumulates zombie children.
  - Verifies strict integer timestamp + single-use nonce + HMAC-SHA256 broker headers on every
    `WS /pty`, `/exec`, `/9p`, and `POST /session-context` request, and permanently latches the
    first verified `(owner_sub_hash, session_id)` for the pod lifetime.
  - For Git push grants (`WS-UX-4d`), runs a memory-only `GitPushGrantManager` +
    `LoopbackGitCredentialServer` on `127.0.0.1:0` with a fresh per-session loopback secret
    (NEVER exposing the pod's `agent-secret`), accepting unidirectional broker-pushed grants and
    revocations on TCP `7682` (`POST /git-push-grant`, `POST /git-push-grant/revoke`) with ZERO
    pod-to-broker network path, and writes `~/.gitconfig` ONLY when the loopback server is live.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import time
from typing import Any, Awaitable, Callable, Mapping
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backends import (  # noqa: E402
    ClientAttachment,
    DEFAULT_COLS,
    DEFAULT_ROWS,
    LocalPtyBackend,
    LocalTmuxBackend,
    RuntimeBackend,
    SlotHandle,
)
from ws_protocol import (  # noqa: E402
    AsyncWebSocketServerConn,
    OP_BINARY,
    OP_TEXT,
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
DEFAULT_LOOPBACK_PORT = 18080
BoundedExecInputQueue: Any = None
EXEC_STDIN_STALL_TIMEOUT_SECONDS: float = 0.0
ExecFrameDecoder: Any = None
MAX_EXEC_INBOUND_BYTES: int = 0
NineP2000LServer: Any = None
NinePFrameDecoder: Any = None
encode_exec_frame: Any = None
run_exec_channel: Any = None
SpiffeGatewayForwarder: Any = None
generate_agent_configs: Any = None
resolve_spiffe_bundle_path: Any = None
seed_airgapped_codex_config: Any = None
write_agent_configs: Any = None
GitCredentialResult: Any = Any
GitPushGrantManager: Any = None
LoopbackGitCredentialServer: Any = None
build_git_credential_config: Any = None
normalize_declared_git_host: Any = None


class _StandaloneGitPushGrantError(Exception):
    def __init__(self, status: int = 400, code: str = "unavailable", message: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


GitPushGrantError: type[Exception] = _StandaloneGitPushGrantError

_STANDALONE_TRACKED_PIDS_LOCK = threading.Lock()
_STANDALONE_TRACKED_PIDS: set[int] = set()


def _standalone_register_tracked_child(pid: int) -> None:
    if pid > 0:
        with _STANDALONE_TRACKED_PIDS_LOCK:
            _STANDALONE_TRACKED_PIDS.add(pid)


def _standalone_unregister_tracked_child(pid: int) -> None:
    if pid > 0:
        with _STANDALONE_TRACKED_PIDS_LOCK:
            _STANDALONE_TRACKED_PIDS.discard(pid)


def _standalone_reap_untracked_zombies() -> list[int]:
    if not _STANDALONE_TRACKED_PIDS_LOCK.acquire(blocking=False):
        return []
    try:
        tracked_snapshot = frozenset(_STANDALONE_TRACKED_PIDS)
    finally:
        _STANDALONE_TRACKED_PIDS_LOCK.release()
    reaped: list[int] = []
    my_pid = os.getpid()
    if Path("/proc").is_dir():
        try:
            proc_entries = os.listdir("/proc")
        except OSError:
            proc_entries = []
        for entry in proc_entries:
            if not entry.isdigit():
                continue
            cand_pid = int(entry)
            if cand_pid in tracked_snapshot or cand_pid == my_pid:
                continue
            try:
                stat_text = Path(f"/proc/{cand_pid}/stat").read_text(encoding="ascii", errors="ignore")
                rparen = stat_text.rfind(")")
                if rparen < 0:
                    continue
                fields = stat_text[rparen + 2 :].split()
                if len(fields) >= 2 and fields[0] == "Z" and int(fields[1]) == my_pid:
                    got_pid, _ = os.waitpid(cand_pid, os.WNOHANG)
                    if got_pid > 0:
                        reaped.append(got_pid)
            except (OSError, ValueError):
                continue
        return reaped
    waitid_fn = getattr(os, "waitid", None)
    p_all = getattr(os, "P_ALL", None)
    wexited = getattr(os, "WEXITED", None)
    wnowait = getattr(os, "WNOWAIT", None)
    if waitid_fn is not None and p_all is not None and wexited is not None and wnowait is not None:
        for _ in range(32):
            try:
                info = waitid_fn(p_all, 0, wexited | os.WNOHANG | wnowait)
            except (ChildProcessError, OSError):
                break
            if info is None or getattr(info, "si_pid", 0) <= 0:
                break
            cand_pid = int(info.si_pid)
            if cand_pid in tracked_snapshot:
                break
            try:
                got_pid, _ = os.waitpid(cand_pid, os.WNOHANG)
                if got_pid > 0:
                    reaped.append(got_pid)
                else:
                    break
            except (ChildProcessError, OSError):
                break
    return reaped


register_tracked_child = _standalone_register_tracked_child
unregister_tracked_child = _standalone_unregister_tracked_child
reap_untracked_zombies = _standalone_reap_untracked_zombies

_desktop_pkg_present = False
try:
    import desktop as _desktop_pkg  # noqa: E402, F401

    _desktop_pkg_present = True
except ImportError as _desktop_err:
    if not _is_missing_desktop_package(_desktop_err, __package__):
        raise

if _desktop_pkg_present:
    from desktop.exec_9p import (  # noqa: E402
        BoundedExecInputQueue,
        EXEC_STDIN_STALL_TIMEOUT_SECONDS,
        ExecFrameDecoder,
        MAX_EXEC_INBOUND_BYTES,
        NineP2000LServer,
        NinePFrameDecoder,
        encode_exec_frame,
        reap_untracked_zombies,
        register_tracked_child,
        run_exec_channel,
        unregister_tracked_child,
    )
    from desktop.gateway_bridge import (  # noqa: E402
        DEFAULT_LOOPBACK_PORT,
        SpiffeGatewayForwarder,
        generate_agent_configs,
        resolve_spiffe_bundle_path,
        seed_airgapped_codex_config,
        write_agent_configs,
    )
    from desktop.git_credential import (  # noqa: E402
        GitCredentialResult,
        GitPushGrantError,
        GitPushGrantManager,
        LoopbackGitCredentialServer,
        build_git_credential_config,
        normalize_declared_git_host,
    )

    _DESKTOP_AVAILABLE = True

AGENT_DEFAULT_PORT = 7682
MAX_CLOCK_SKEW_SECONDS = 30.0
MAX_AGENT_CLIENTS = 32
PR_SET_DUMPABLE = 4
OWNER_HASH_RE = re.compile(r"^[0-9a-f]{12}$")
SESSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{9,12}$")
ALLOWED_GIT_IDENTITY_ENV_KEYS: frozenset[str] = frozenset(
    {"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"}
)
SINGLE_VALUE_AGENT_HEADERS: frozenset[str] = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "x-nexus-agent-timestamp",
        "x-nexus-agent-nonce",
        "x-nexus-agent-signature",
        "x-nexus-session-id",
        "x-nexus-owner-hash",
    }
)


def _standalone_seed_airgapped_codex_config(codex_home_dir: Path) -> Path:
    """Seeds minimal air-gapped `~/.codex/config.toml` without requiring `desktop/` modules."""
    if os.path.lexists(codex_home_dir) and codex_home_dir.is_symlink():
        raise ValueError(f"refusing to write config through symlink {codex_home_dir}")
    codex_home_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(codex_home_dir, 0o700)
    cfg_path = codex_home_dir / "config.toml"
    if os.path.lexists(cfg_path) and cfg_path.is_symlink():
        raise ValueError(f"refusing to write config through symlink {cfg_path}")
    if not cfg_path.exists():
        content = (
            "# Generated by nexus terminal-workbench (air-gapped defaults, zero API keys)\n"
            "check_for_update_on_startup = false\n\n"
            "[features]\n"
            "daemon_auto_start = false\n"
            "plugins = false\n"
        )
        fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(content)
        os.chmod(cfg_path, 0o600)
    return cfg_path


def _is_under_tmp(path: Path) -> bool:
    try:
        resolved = path.resolve()
        tmp_root = Path("/tmp").resolve()
        return resolved == tmp_root or resolved.is_relative_to(tmp_root)
    except OSError:
        return False


def _resolve_non_tmp_pod_codex_home(base_dir: Path) -> Path | None:
    """Prefers per-pod `/home/nonroot/.codex` when `base_dir` lives under `/tmp` and `/home/nonroot` is writable."""
    if not _is_under_tmp(base_dir):
        return None
    nonroot_home = Path("/home/nonroot")
    try:
        if (
            nonroot_home.is_dir()
            and not nonroot_home.is_symlink()
            and os.access(nonroot_home, os.W_OK | os.X_OK)
        ):
            cand = nonroot_home / ".codex"
            if os.path.lexists(cand) and cand.is_symlink():
                return None
            return cand
    except OSError:
        return None
    return None


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def harden_process_dumpable() -> bool:
    """Disables Linux process dumpability (`PR_SET_DUMPABLE=0`) to block same-UID `/proc/1` & `ptrace`."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        return rc == 0
    except Exception:  # noqa: BLE001
        return False


def _install_sigchld_reaper() -> None:
    """Reaps ONLY untracked orphaned grandchildren when session_agent runs as container PID 1 (R1-M3)."""

    def _reap(_signum: int, _frame: object) -> None:
        reap_untracked_zombies()

    try:
        signal.signal(signal.SIGCHLD, _reap)
    except (OSError, ValueError):
        pass


def compute_agent_signature(
    secret: str,
    timestamp: str,
    nonce: str,
    session_id: str,
    owner_sub_hash: str,
    *,
    channel: str = "pty",
    route: str | None = None,
    body: bytes | None = None,
) -> str:
    """Computes the canonical HMAC-SHA256 proof binding broker -> session_agent request headers.

    For HTTP control routes (`channel="control"`), binds both exact HTTP `route` and `sha256(body)`
    so route swaps or body tampering on plaintext TCP 7682 fail closed (R3-M1).
    """
    if route is not None or body is not None:
        body_sha = hashlib.sha256(body or b"").hexdigest()
        payload = f"{channel}:{timestamp}:{nonce}:{session_id}:{owner_sub_hash}:{route or ''}:{body_sha}".encode(
            "utf-8"
        )
    else:
        payload = f"{channel}:{timestamp}:{nonce}:{session_id}:{owner_sub_hash}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


class SessionAgentServer:
    """Single-pod PTY/tmux + exec + non-root 9p2000.L WebSocket agent verified by per-pod HMAC-SHA256 + single-owner latch."""

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = AGENT_DEFAULT_PORT,
        secret: str = "",
        secret_file: Path | None = None,
        scratch_dir: Path | None = None,
        work_dir: Path | None = None,
        workspace_template: Path | None = None,
        backend_mode: str = "auto",
        codex_mode: str = "pod",
        gateway_url: str = "",
        gateway_loopback_port: int = DEFAULT_LOOPBACK_PORT,
        gateway_server_hostname: str | None = None,
        spiffe_dir: Path | None = None,
        spiffe_trust_domain: str = "",
        delegated_actor_fn: Callable[[], str] | None = None,
        allowed_git_host: str = "",
        route_tier: str = "hosted",
        git_credential_resolver: Callable[[str, str, str, str, str], Awaitable[GitCredentialResult]] | None = None,
        git_credential_eraser: Callable[[str, str, str], Awaitable[int]] | None = None,
    ) -> None:
        if not secret and secret_file is not None:
            secret = Path(secret_file).read_text(encoding="utf-8").strip()
        if not secret or len(secret) < 32:
            raise ValueError("session_agent requires a non-empty per-pod secret (>= 32 chars)")
        if codex_mode not in ("pod", "tab"):
            raise ValueError(f"unsupported codex_mode {codex_mode!r}")
        if route_tier not in ("hosted", "self-hosted"):
            raise ValueError(f"unsupported route_tier {route_tier!r}")
        if not _DESKTOP_AVAILABLE and codex_mode != "pod":
            raise RuntimeError("desktop runtime modules are required when codex_mode is not 'pod'")
        if gateway_url.strip() and not _DESKTOP_AVAILABLE:
            raise RuntimeError("desktop gateway_bridge module is required when gateway_url is configured")
        if allowed_git_host.strip() and (not _DESKTOP_AVAILABLE or normalize_declared_git_host is None):
            raise RuntimeError("desktop git_credential module is required when allowed_git_host is configured")
        self.host = host
        self.port = port
        self._secret = secret
        self.codex_mode = codex_mode
        self.gateway_url = gateway_url.strip()
        self.gateway_loopback_port = int(gateway_loopback_port)
        self.gateway_server_hostname = gateway_server_hostname
        self.spiffe_dir = Path(spiffe_dir) if spiffe_dir is not None else None
        self.spiffe_trust_domain = spiffe_trust_domain.strip()
        self._delegated_actor_fn = delegated_actor_fn
        self.allowed_git_host = normalize_declared_git_host(allowed_git_host) if allowed_git_host.strip() else ""
        self.route_tier = route_tier
        self._git_credential_resolver = git_credential_resolver
        self._git_credential_eraser = git_credential_eraser

        self.gateway_forwarder: SpiffeGatewayForwarder | None = None
        self.git_credential_server: LoopbackGitCredentialServer | None = None
        self._local_git_grants: GitPushGrantManager | None = None
        self._git_loopback_secret: str = ""
        self._git_identity_env: dict[str, str] = {}
        self._session_extra_env: dict[str, str] = {}

        self._owns_scratch = scratch_dir is None
        if scratch_dir is None:
            self.scratch_dir = Path(tempfile.mkdtemp(prefix="nexus-agent-"))
        else:
            self.scratch_dir = scratch_dir.resolve()
            self.scratch_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.scratch_dir, 0o700)
        self.work_dir: Path | None = None
        if work_dir is not None:
            try:
                if not (os.path.lexists(work_dir) and work_dir.is_symlink()):
                    resolved_work = work_dir.resolve()
                    resolved_work.mkdir(parents=True, exist_ok=True)
                    if resolved_work.is_dir() and not resolved_work.is_symlink() and os.access(resolved_work, os.W_OK | os.X_OK):
                        self.work_dir = resolved_work
            except OSError:
                self.work_dir = None
        else:
            default_work = Path("/work")
            try:
                if default_work.is_dir() and not default_work.is_symlink() and os.access(default_work, os.W_OK | os.X_OK):
                    self.work_dir = default_work.resolve()
            except OSError:
                self.work_dir = None

        use_tmux = backend_mode == "local-tmux" or (backend_mode == "auto" and shutil.which("tmux") is not None)
        if use_tmux:
            self.backend: RuntimeBackend = LocalTmuxBackend(
                warm_pool_size=0,
                state_dir=self.scratch_dir,
                workspace_template=workspace_template,
                work_dir=self.work_dir,
            )
        else:
            self.backend = LocalPtyBackend(
                warm_pool_size=0,
                state_dir=self.scratch_dir,
                workspace_template=workspace_template,
                work_dir=self.work_dir,
            )

        self._lock = asyncio.Lock()
        self._slot: SlotHandle | None = None
        self._latched_owner: str | None = None
        self._latched_session_id: str | None = None
        self._seen_nonces: dict[str, float] = {}
        self._active_clients = 0
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = port

    def _prune_nonces(self, now: float) -> None:
        cutoff = now - (MAX_CLOCK_SKEW_SECONDS * 2.0)
        expired = [k for k, ts in self._seen_nonces.items() if ts < cutoff]
        for k in expired:
            self._seen_nonces.pop(k, None)

    def _precheck_broker_headers(self, headers: Mapping[str, str]) -> tuple[str, str, str, str, str, float]:
        """Validates required broker auth header presence, format, and skew BEFORE reading POST bodies."""
        lower = {k.lower(): v.strip() for k, v in headers.items()}
        ts_str = lower.get("x-nexus-agent-timestamp", "")
        nonce = lower.get("x-nexus-agent-nonce", "")
        sig = lower.get("x-nexus-agent-signature", "")
        session_id = lower.get("x-nexus-session-id", "")
        owner_hash = lower.get("x-nexus-owner-hash", "")

        if not (ts_str and nonce and sig and session_id and owner_hash):
            raise PermissionError("401:missing required broker authentication headers")
        if not SESSION_ID_RE.fullmatch(session_id) or not OWNER_HASH_RE.fullmatch(owner_hash):
            raise PermissionError("400:invalid session_id or owner_sub_hash format")
        if not NONCE_RE.fullmatch(nonce):
            raise PermissionError("401:invalid nonce format")
        if not TIMESTAMP_RE.fullmatch(ts_str):
            raise PermissionError("401:invalid timestamp format (expected integer unix epoch)")

        ts_val = float(int(ts_str))
        if not math.isfinite(ts_val):
            raise PermissionError("401:non-finite timestamp")

        now = time.time()
        if abs(now - ts_val) > MAX_CLOCK_SKEW_SECONDS:
            raise PermissionError("401:agent request timestamp outside allowed skew window")
        return ts_str, nonce, sig, session_id, owner_hash, now

    def _verify_broker_headers(
        self,
        headers: Mapping[str, str],
        *,
        channel: str = "pty",
        route: str | None = None,
        body: bytes | None = None,
    ) -> tuple[str, str]:
        ts_str, nonce, sig, session_id, owner_hash, now = self._precheck_broker_headers(headers)

        expected_sig = compute_agent_signature(
            self._secret,
            ts_str,
            nonce,
            session_id,
            owner_hash,
            channel=channel,
            route=route,
            body=body,
        )
        if not hmac.compare_digest(sig.lower().encode("utf-8"), expected_sig.lower().encode("utf-8")):
            raise PermissionError("401:invalid broker HMAC-SHA256 signature")

        self._prune_nonces(now)
        if nonce in self._seen_nonces:
            raise PermissionError("401:replayed broker nonce")
        if len(self._seen_nonces) >= 4096:
            oldest = min(self._seen_nonces, key=lambda k: self._seen_nonces[k])
            self._seen_nonces.pop(oldest, None)
        self._seen_nonces[nonce] = now

        if self._latched_owner is not None:
            if not hmac.compare_digest(
                self._latched_owner.encode("utf-8"), owner_hash.encode("utf-8")
            ) or not hmac.compare_digest(
                (self._latched_session_id or "").encode("utf-8"), session_id.encode("utf-8")
            ):
                raise PermissionError("403:session pod is permanently latched to another owner/session")

        return session_id, owner_hash

    async def _ensure_git_credential_server(self, owner_hash: str, session_id: str) -> None:
        if self.git_credential_server is not None or not self.allowed_git_host:
            return
        # Dedicated per-session loopback secret (NEVER exposes pod `self._secret` to user shells!).
        self._git_loopback_secret = secrets.token_hex(32)
        if self._git_credential_resolver is not None:
            srv = LoopbackGitCredentialServer(
                resolve_fn=self._git_credential_resolver,
                erase_fn=self._git_credential_eraser,
                channel_secret=self._git_loopback_secret,
                expected_session_id=session_id,
                expected_owner_sub_hash=owner_hash,
                bind_host="127.0.0.1",
                bind_port=0,
            )
        else:
            # R2-C1: Unidirectional broker -> pod push grants held strictly in-memory inside session_agent
            # (PR_SET_DUMPABLE=0, zero pod -> broker network path!).
            if self._local_git_grants is None:
                self._local_git_grants = GitPushGrantManager(
                    allowed_git_host=self.allowed_git_host,
                    active_session_checker=lambda sid, owner: (
                        self._latched_session_id is not None
                        and self._latched_owner is not None
                        and hmac.compare_digest(sid.encode("utf-8"), self._latched_session_id.encode("utf-8"))
                        and hmac.compare_digest(owner.encode("utf-8"), self._latched_owner.encode("utf-8"))
                    ),
                )
            srv = LoopbackGitCredentialServer(
                grant_manager=self._local_git_grants,
                channel_secret=self._git_loopback_secret,
                expected_session_id=session_id,
                expected_owner_sub_hash=owner_hash,
                bind_host="127.0.0.1",
                bind_port=0,
            )
        await srv.start()
        self.git_credential_server = srv

    def _resolve_codex_home_dir(self, slot: SlotHandle | None = None) -> Path | None:
        base_dir = slot.home_dir if slot is not None else self.scratch_dir
        non_tmp = _resolve_non_tmp_pod_codex_home(base_dir)
        if non_tmp is not None:
            return non_tmp
        return (slot.home_dir / ".codex") if slot is not None else None

    def _refresh_session_env(
        self,
        owner_hash: str,
        session_id: str,
        *,
        gateway_ready_port: int | None = None,
    ) -> None:
        env: dict[str, str] = {}
        for k, v in self._git_identity_env.items():
            if k in ALLOWED_GIT_IDENTITY_ENV_KEYS and v:
                env[k] = v
        codex_home = self._resolve_codex_home_dir(self._slot)
        if codex_home is not None:
            try:
                if not (os.path.lexists(codex_home) and codex_home.is_symlink()):
                    codex_home.mkdir(parents=True, exist_ok=True)
                    os.chmod(codex_home, 0o700)
                    env["CODEX_HOME"] = str(codex_home)
            except OSError:
                pass
        if self.git_credential_server is not None:
            env["NEXUS_GIT_CREDENTIAL_URL"] = self.git_credential_server.endpoint_url
            env["NEXUS_GIT_CREDENTIAL_TOKEN"] = self._git_loopback_secret
            env["NEXUS_SESSION_ID"] = session_id
            env["NEXUS_OWNER_SUB_HASH"] = owner_hash
        if self.gateway_url and self.codex_mode == "pod" and gateway_ready_port is not None and gateway_ready_port > 0:
            env["OPENAI_BASE_URL"] = f"http://127.0.0.1:{gateway_ready_port}/v1/{self.route_tier}"
        self._session_extra_env = env

    def _probe_gateway_loopback_ready_sync(self) -> tuple[bool, int]:
        if self.gateway_forwarder is not None:
            return True, self.gateway_forwarder.bound_port
        if not self.gateway_url or self.gateway_loopback_port <= 0:
            return False, self.gateway_loopback_port
        req = Request(f"http://127.0.0.1:{self.gateway_loopback_port}/healthz", method="GET")
        opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        try:
            with opener.open(req, timeout=0.5) as resp:
                return int(resp.status) == 200, self.gateway_loopback_port
        except Exception:  # noqa: BLE001
            return False, self.gateway_loopback_port

    async def _ensure_slot_locked(self, owner_hash: str, session_id: str) -> SlotHandle:
        if self._latched_owner is not None:
            if self._latched_owner != owner_hash or self._latched_session_id != session_id:
                raise PermissionError("403:session pod is permanently latched to another owner/session")
        else:
            self._latched_owner = owner_hash
            self._latched_session_id = session_id
        await self._ensure_git_credential_server(owner_hash, session_id)
        gw_ready_port: int | None = None
        if self.gateway_url and self.codex_mode == "pod" and self.gateway_loopback_port > 0:
            gw_ready, probed_port = await asyncio.to_thread(self._probe_gateway_loopback_ready_sync)
            if gw_ready and probed_port > 0:
                gw_ready_port = probed_port
        self._refresh_session_env(owner_hash, session_id, gateway_ready_port=gw_ready_port)
        if self._slot is None:
            if isinstance(self.backend, (LocalTmuxBackend, LocalPtyBackend)):
                slot, _warm, _ms = await self.backend.claim_slot(
                    owner_hash, session_id, extra_env=self._session_extra_env or None
                )
            else:
                slot, _warm, _ms = await self.backend.claim_slot(owner_hash, session_id)
            if slot._pty_proc is not None and slot._pty_proc.pid:
                register_tracked_child(slot._pty_proc.pid)
            self._slot = slot
            await self._provision_slot_runtime_configs(slot, gateway_ready_port=gw_ready_port)
        elif isinstance(self.backend, LocalTmuxBackend) and self._session_extra_env:
            await asyncio.to_thread(self.backend.update_slot_env_sync, self._slot, self._session_extra_env)
        return self._slot

    async def _ensure_slot(self, owner_hash: str, session_id: str) -> SlotHandle:
        async with self._lock:
            return await self._ensure_slot_locked(owner_hash, session_id)

    async def _provision_slot_runtime_configs(
        self, slot: SlotHandle, *, gateway_ready_port: int | None = None
    ) -> None:
        """Seeds default air-gapped `~/.codex/config.toml` if absent, writes zero-key pod-mode
        TOML configs ONLY when the loopback forwarder is live, and writes host-pinned `.gitconfig`
        ONLY when the loopback Git credential server is live.
        """
        codex_home = self._resolve_codex_home_dir(slot) or (slot.home_dir / ".codex")
        seed_fn = seed_airgapped_codex_config if (_DESKTOP_AVAILABLE and seed_airgapped_codex_config is not None) else _standalone_seed_airgapped_codex_config
        seed_targets = [slot.home_dir / ".codex"]
        if codex_home != seed_targets[0]:
            seed_targets.append(codex_home)
        for target_dir in seed_targets:
            if not (os.path.lexists(target_dir) and target_dir.is_symlink()):
                seed_fn(target_dir)

        if not _DESKTOP_AVAILABLE:
            return
        if self.gateway_url and self.codex_mode == "pod":
            port = gateway_ready_port
            if port is None:
                gw_ready, probed_port = await asyncio.to_thread(self._probe_gateway_loopback_ready_sync)
                port = probed_port if gw_ready else None
            if port is not None and port > 0:
                configs = generate_agent_configs(
                    codex_mode="pod",
                    route_tier=self.route_tier,
                    loopback_port=port,
                    workdir=str(self._resolve_work_root(slot)),
                )
                write_agent_configs(
                    slot.home_dir,
                    configs,
                    codex_home_dir=codex_home,
                    seed_codex_config=True,
                )

        if self.allowed_git_host and self.git_credential_server is not None:
            gitconfig = slot.home_dir / ".gitconfig"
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

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str = "application/json",
    ) -> None:
        headers = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
        ]
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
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

            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) < 2:
                await self._send_http(writer, 400, "Bad Request", b'{"error":"malformed request"}')
                return
            method, target = parts[0].upper(), parts[1].split("?", 1)[0]
            headers: dict[str, str] = {}
            seen_lower: set[str] = set()
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    ks = k.strip()
                    kl = ks.lower()
                    if kl in SINGLE_VALUE_AGENT_HEADERS and kl in seen_lower:
                        await self._send_http(
                            writer,
                            400,
                            "Bad Request",
                            json.dumps({"error": f"duplicate header {kl} refused"}).encode("utf-8"),
                        )
                        return
                    seen_lower.add(kl)
                    headers[ks] = v.strip()

            if method == "GET" and target in ("/healthz", "/readyz"):
                health: dict[str, Any] = {
                    "status": "ok",
                    "backend": self.backend.backend_name,
                    "latched": self._latched_owner is not None,
                    "clients": self._active_clients,
                    "git_credential_ready": self.git_credential_server is not None,
                    "route_tier": self.route_tier,
                }
                if self.gateway_forwarder is not None:
                    health["gateway_loopback_port"] = self.gateway_forwarder.bound_port
                    health["codex_mode"] = self.codex_mode
                payload = json.dumps(health).encode("utf-8")
                await self._send_http(writer, 200, "OK", payload)
                return

            if method == "POST" and target in ("/session-context", "/git-push-grant", "/git-push-grant/revoke"):
                lower_h = {k.lower(): v.strip() for k, v in headers.items()}
                if "transfer-encoding" in lower_h:
                    await self._send_http(writer, 400, "Bad Request", b'{"error":"transfer-encoding refused"}')
                    return
                raw_cl = lower_h.get("content-length", "0")
                if not (raw_cl.isascii() and raw_cl.isdigit()):
                    await self._send_http(writer, 400, "Bad Request", b'{"error":"invalid content-length"}')
                    return
                cl = int(raw_cl)
                if cl > 16384:
                    await self._send_http(writer, 413, "Payload Too Large", b'{"error":"body too large"}')
                    return
                try:
                    self._precheck_broker_headers(headers)
                except PermissionError as exc:
                    raw = str(exc)
                    code_str, msg = raw.split(":", 1) if ":" in raw else ("403", raw)
                    code = int(code_str)
                    reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden"}.get(code, "Forbidden")
                    await self._send_http(writer, code, reason, json.dumps({"error": msg}).encode("utf-8"))
                    return
                body = await asyncio.wait_for(reader.readexactly(cl), timeout=10.0) if cl > 0 else b""
                try:
                    session_id, owner_hash = self._verify_broker_headers(
                        headers, channel="control", route=target, body=body
                    )
                except PermissionError as exc:
                    raw = str(exc)
                    code_str, msg = raw.split(":", 1) if ":" in raw else ("403", raw)
                    code = int(code_str)
                    reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden"}.get(code, "Forbidden")
                    await self._send_http(writer, code, reason, json.dumps({"error": msg}).encode("utf-8"))
                    return
                try:
                    ctx = json.loads(body.decode("utf-8")) if body else {}
                    if not isinstance(ctx, dict):
                        raise ValueError("JSON object required")
                except Exception:  # noqa: BLE001
                    await self._send_http(writer, 400, "Bad Request", b'{"error":"invalid JSON body"}')
                    return

                if target == "/session-context":
                    async with self._lock:
                        raw_git = ctx.get("git_identity")
                        if isinstance(raw_git, dict):
                            clean_git: dict[str, str] = {}
                            for gk, gv in raw_git.items():
                                if gk in ALLOWED_GIT_IDENTITY_ENV_KEYS and isinstance(gv, str) and gv.strip():
                                    if not any(ord(c) < 0x20 or ord(c) == 0x7F for c in gv):
                                        clean_git[gk] = gv.strip()
                            self._git_identity_env = clean_git
                        slot = await self._ensure_slot_locked(owner_hash, session_id)
                        await self._provision_slot_runtime_configs(slot)
                    await self._send_http(
                        writer,
                        200,
                        "OK",
                        json.dumps(
                            {
                                "ok": True,
                                "git_identity_keys": sorted(self._git_identity_env.keys()),
                                "git_credential_ready": self.git_credential_server is not None,
                            }
                        ).encode("utf-8"),
                    )
                    return

                if target == "/git-push-grant":
                    if not self.allowed_git_host:
                        await self._send_http(writer, 404, "Not Found", b'{"error":"git push grants not enabled"}')
                        return
                    async with self._lock:
                        slot = await self._ensure_slot_locked(owner_hash, session_id)
                        await self._provision_slot_runtime_configs(slot)
                        if self._local_git_grants is None:
                            await self._send_http(
                                writer, 404, "Not Found", b'{"error":"in-pod git push grants not enabled"}'
                            )
                            return
                        try:
                            grant = self._local_git_grants.issue_push_grant(
                                owner_sub_hash=owner_hash,
                                session_id=session_id,
                                repository=str(ctx.get("repository") or ""),
                                credential_secret=str(ctx.get("credential_secret") or ""),
                                credential_username=str(ctx.get("credential_username") or "oauth2"),
                                scope=str(ctx.get("scope") or "write:repository"),
                                human_confirmed=ctx.get("human_confirmed", False),
                                ttl_seconds=ctx.get("ttl_seconds", 300),
                                grant_id=str(ctx["grant_id"]) if ctx.get("grant_id") else None,
                            )
                        except GitPushGrantError as exc:
                            reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}.get(
                                exc.status, "Bad Request"
                            )
                            await self._send_http(
                                writer,
                                exc.status,
                                reason,
                                json.dumps({"error": exc.code, "message": exc.message}).encode("utf-8"),
                            )
                            return
                    await self._send_http(writer, 201, "Created", json.dumps(grant.to_public_dict()).encode("utf-8"))
                    return

                # POST /git-push-grant/revoke
                if not self.allowed_git_host or self._local_git_grants is None:
                    await self._send_http(writer, 404, "Not Found", b'{"error":"git push grants not enabled"}')
                    return
                async with self._lock:
                    if ctx.get("revoke_all") is True:
                        count = self._local_git_grants.revoke_session(session_id)
                        await self._send_http(writer, 200, "OK", json.dumps({"revoked": count}).encode("utf-8"))
                        return
                    gid = str(ctx.get("grant_id") or "").strip()
                    if not gid:
                        await self._send_http(writer, 400, "Bad Request", b'{"error":"grant_id required"}')
                        return
                    revoked = self._local_git_grants.revoke_grant(gid, owner_hash, session_id=session_id)
                if not revoked:
                    await self._send_http(writer, 404, "Not Found", b'{"error":"push grant not found"}')
                    return
                await self._send_http(writer, 200, "OK", json.dumps({"revoked": True, "grant_id": gid}).encode("utf-8"))
                return

            if method == "GET" and target in ("/pty", "/exec", "/9p"):
                channel = target[1:]
                if channel in ("exec", "9p") and not _DESKTOP_AVAILABLE:
                    await self._send_http(
                        writer,
                        404,
                        "Not Found",
                        b'{"error":"desktop exec/9p channels are unavailable in standalone terminal-workbench"}',
                    )
                    return
                if self._active_clients >= MAX_AGENT_CLIENTS:
                    await self._send_http(
                        writer, 429, "Too Many Requests", b'{"error":"max concurrent clients reached"}'
                    )
                    return
                try:
                    ws_key = validate_ws_upgrade_headers(headers)
                except WebSocketError as exc:
                    await self._send_http(writer, 400, "Bad Request", json.dumps({"error": str(exc)}).encode("utf-8"))
                    return
                try:
                    session_id, owner_hash = self._verify_broker_headers(headers, channel=channel)
                    slot = await self._ensure_slot(owner_hash, session_id)
                except PermissionError as exc:
                    raw = str(exc)
                    code_str, msg = raw.split(":", 1) if ":" in raw else ("403", raw)
                    code = int(code_str)
                    reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden"}.get(code, "Forbidden")
                    await self._send_http(writer, code, reason, json.dumps({"error": msg}).encode("utf-8"))
                    return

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

                ws = AsyncWebSocketServerConn(reader, writer)
                if channel == "pty":
                    await self._serve_pty_ws(ws, slot)
                elif channel == "exec":
                    await self._serve_exec_ws(ws, slot)
                elif channel == "9p":
                    await self._serve_9p_ws(ws, slot)
                return

            await self._send_http(writer, 404, "Not Found", b'{"error":"not found"}')
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _serve_pty_ws(self, ws: AsyncWebSocketServerConn, slot: SlotHandle) -> None:
        loop = asyncio.get_running_loop()
        out_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)
        self._active_clients += 1
        attachment: ClientAttachment | None = None

        def _on_output(chunk: bytes) -> None:
            if out_queue.full():
                try:
                    out_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                out_queue.put_nowait(chunk)
            except asyncio.QueueFull:
                pass

        def _on_exit() -> None:
            if out_queue.full():
                try:
                    out_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                out_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass

        async def _pump_output() -> None:
            while not ws.closed:
                chunk = await out_queue.get()
                if chunk is None:
                    await ws.close(1000, "pty exited")
                    return
                await ws.send_binary(chunk)

        pump_task: asyncio.Task[None] | None = None
        try:
            attachment = await self.backend.attach_client(
                slot,
                on_output=_on_output,
                on_exit=_on_exit,
                cols=DEFAULT_COLS,
                rows=DEFAULT_ROWS,
            )
            pump_task = loop.create_task(_pump_output())
            while not ws.closed:
                msg = await ws.recv()
                if msg.opcode == OP_BINARY:
                    await attachment.write(msg.payload)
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
                        await attachment.resize(cols, rows)
                    elif ctype == "input" and isinstance(ctrl.get("data"), str):
                        await attachment.write(ctrl["data"].encode("utf-8"))
                    elif ctype == "ping":
                        await ws.send_text(json.dumps({"type": "pong"}))
        except (WebSocketClosed, WebSocketError):
            pass
        finally:
            self._active_clients = max(0, self._active_clients - 1)
            if pump_task is not None:
                pump_task.cancel()
                try:
                    await pump_task
                except BaseException:
                    pass
            if attachment is not None:
                await attachment.detach()
            await ws.close(1000, "")

    def _resolve_work_root(self, slot: SlotHandle) -> Path:
        return self.work_dir if self.work_dir is not None else slot.workspace_dir

    async def _serve_exec_ws(self, ws: AsyncWebSocketServerConn, slot: SlotHandle) -> None:
        self._active_clients += 1
        decoder = ExecFrameDecoder(max_frame_bytes=MAX_EXEC_INBOUND_BYTES)
        in_queue = BoundedExecInputQueue()
        stdin_overflow = False
        consumed_pkts = 0
        pending_packets = 0

        async def _send_consumed(count: int) -> None:
            if count > 0 and not ws.closed:
                try:
                    await ws.send_text(
                        json.dumps(
                            {
                                "type": "stream_consumed",
                                "packets": count,
                                "free_bytes": in_queue.free_bytes(),
                            }
                        )
                    )
                except Exception:  # noqa: BLE001
                    pass

        def _is_ws_dead() -> bool:
            return ws.closed or ws._reader.at_eof()

        async def _ws_reader() -> None:
            nonlocal stdin_overflow, pending_packets
            try:
                while not ws.closed:
                    msg = await ws.recv()
                    if msg.opcode != OP_BINARY:
                        continue
                    # R5-M1: Enforce <= 64 KiB per inbound /exec WS message and decoded frame (1009 on oversize).
                    if len(msg.payload) > MAX_EXEC_INBOUND_BYTES:
                        await ws.close(1009, "exec message exceeds 64 KiB limit")
                        return
                    try:
                        frames = decoder.feed(msg.payload)
                    except ValueError:
                        await ws.close(1009, "exec frame exceeds 64 KiB limit")
                        return
                    # R5-M1: Carry partial-frame packet credit until a decoded frame is actually consumed!
                    pending_packets += 1
                    if not frames:
                        continue
                    pkt_credit_batch = pending_packets
                    pending_packets = 0
                    last_idx = len(frames) - 1
                    for idx, frame in enumerate(frames):
                        pkt_credit = pkt_credit_batch if idx == last_idx else 0
                        try:
                            # R3-M1 / R4-M1 / R2-M7: Disconnect-aware bounded backpressure on 256-packet / 8 MiB queue;
                            # compliant Wisp and --agent-ws clients stay <= 64 packets via flow-control credits, while
                            # non-compliant senders stalling past cap fail closed with 1008 and immediate PGID teardown.
                            ok = await in_queue.put(
                                frame,
                                pkt_credit=pkt_credit,
                                timeout=EXEC_STDIN_STALL_TIMEOUT_SECONDS,
                                is_closed_fn=_is_ws_dead,
                            )
                            if not ok:
                                return
                        except asyncio.QueueFull:
                            stdin_overflow = True
                            await ws.close(1008, "exec stdin buffer overflow")
                            return
            except (WebSocketClosed, WebSocketError):
                pass
            finally:
                # Signal immediate EOF/disconnect to run_exec_channel so child process group is killed (R1-M2).
                in_queue.put_disconnect_nowait()

        async def _recv_frame() -> tuple[int, bytes] | None:
            nonlocal consumed_pkts
            frame, pkt_credit = await in_queue.get()
            if pkt_credit > 0:
                consumed_pkts += pkt_credit
                if consumed_pkts >= 16 or in_queue.empty():
                    to_send = consumed_pkts
                    consumed_pkts = 0
                    await _send_consumed(to_send)
            return frame

        async def _send_frame(msg_type: int, payload: bytes) -> None:
            if not ws.closed:
                await ws.send_binary(encode_exec_frame(msg_type, payload))

        reader_task = asyncio.create_task(_ws_reader())
        exec_task = asyncio.create_task(
            run_exec_channel(
                self._resolve_work_root(slot),
                slot.slot_id,
                _recv_frame,
                _send_frame,
                home_dir=slot.home_dir,
                tmp_dir=slot.tmp_dir,
                extra_env=self._session_extra_env or None,
            )
        )
        try:
            done, pending = await asyncio.wait(
                {reader_task, exec_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if reader_task in done and exec_task in pending:
                if stdin_overflow:
                    # R2-M7: Child is blocked on stdin backpressure; cancel immediately to kill PGID.
                    exec_task.cancel()
                    try:
                        await exec_task
                    except BaseException:
                        pass
                else:
                    # Give exec_task brief grace to receive None EOF and kill child PGID, then cancel.
                    try:
                        await asyncio.wait_for(exec_task, timeout=1.5)
                    except asyncio.TimeoutError:
                        exec_task.cancel()
                        try:
                            await exec_task
                        except BaseException:
                            pass
            else:
                reader_task.cancel()
                try:
                    await reader_task
                except BaseException:
                    pass
                if not exec_task.done():
                    await exec_task
        finally:
            for t in (reader_task, exec_task):
                if not t.done():
                    t.cancel()
                    try:
                        await t
                    except BaseException:
                        pass
            self._active_clients = max(0, self._active_clients - 1)
            await ws.close(1000, "")

    async def _serve_9p_ws(self, ws: AsyncWebSocketServerConn, slot: SlotHandle) -> None:
        self._active_clients += 1
        server = NineP2000LServer(self._resolve_work_root(slot))
        decoder = NinePFrameDecoder()
        consumed_pkts = 0
        try:
            while not ws.closed:
                msg = await ws.recv()
                if msg.opcode != OP_BINARY:
                    continue
                try:
                    packets = decoder.feed(msg.payload)
                except ValueError:
                    await ws.close(1002, "malformed 9p2000.L frame")
                    return
                for pkt in packets:
                    resp = await asyncio.to_thread(server.handle_packet, pkt)
                    await ws.send_binary(resp)
                consumed_pkts += 1
                if consumed_pkts >= 32:
                    await ws.send_text(json.dumps({"type": "stream_consumed", "packets": consumed_pkts}))
                    consumed_pkts = 0
        except (WebSocketClosed, WebSocketError):
            pass
        finally:
            server.close()
            self._active_clients = max(0, self._active_clients - 1)
            await ws.close(1000, "")

    async def start(self) -> None:
        await self.backend.start()
        if self.gateway_url and self.spiffe_dir is not None and self._delegated_actor_fn is not None:
            if not _DESKTOP_AVAILABLE or SpiffeGatewayForwarder is None:
                raise RuntimeError("desktop gateway_bridge module is required when gateway_url is configured")
            self.gateway_forwarder = SpiffeGatewayForwarder(
                gateway_url=self.gateway_url,
                svid_cert_path=self.spiffe_dir / "svid.pem",
                svid_key_path=self.spiffe_dir / "svid_key.pem",
                trust_bundle_path=resolve_spiffe_bundle_path(self.spiffe_dir),
                delegated_actor_fn=self._delegated_actor_fn,
                bind_host="127.0.0.1",
                bind_port=self.gateway_loopback_port,
                server_hostname=self.gateway_server_hostname,
                route_tier=self.route_tier,
            )
            await self.gateway_forwarder.start()
        self._server = await asyncio.start_server(self._handle_connection, self.host, self.port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self.git_credential_server is not None:
            await self.git_credential_server.shutdown()
            self.git_credential_server = None
        if self.gateway_forwarder is not None:
            await self.gateway_forwarder.shutdown()
            self.gateway_forwarder = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self._slot is not None:
            pty_pid = self._slot._pty_proc.pid if self._slot._pty_proc is not None else None
            await self.backend.destroy_slot(self._slot)
            if pty_pid:
                unregister_tracked_child(pty_pid)
            self._slot = None
        await self.backend.shutdown()
        if self._owns_scratch:
            shutil.rmtree(self.scratch_dir, ignore_errors=True)


def _load_secret(args: argparse.Namespace) -> str:
    if args.secret_file:
        return Path(args.secret_file).read_text(encoding="utf-8").strip()
    return os.environ.pop("NEXUS_AGENT_SECRET", "").strip()


async def _run_cli(args: argparse.Namespace) -> int:
    harden_process_dumpable()
    loop = asyncio.get_running_loop()
    # R2-H1: Register SIGCHLD reaper on the event loop so it never interrupts a thread holding a lock.
    try:
        loop.add_signal_handler(signal.SIGCHLD, reap_untracked_zombies)
    except (NotImplementedError, RuntimeError):
        _install_sigchld_reaper()
    secret = _load_secret(args)
    if not secret or len(secret) < 32:
        print("error: --secret-file (or NEXUS_AGENT_SECRET) with >= 32 chars is required", file=sys.stderr)
        return 2
    agent = SessionAgentServer(
        host=args.host,
        port=args.port,
        secret=secret,
        scratch_dir=Path(args.scratch_dir) if args.scratch_dir else None,
        work_dir=Path(args.work_dir) if args.work_dir else None,
        workspace_template=Path(args.workspace_template) if args.workspace_template else None,
        backend_mode=args.backend,
        codex_mode=args.codex_mode,
        gateway_url=args.gateway_url or "",
        gateway_loopback_port=args.gateway_loopback_port,
        allowed_git_host=args.allowed_git_host or "",
        route_tier=args.route_tier,
    )
    await agent.start()
    stop_event = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    print(
        json.dumps(
            {
                "event": "session_agent_ready",
                "host": agent.host,
                "port": agent.bound_port,
                "backend": agent.backend.backend_name,
            }
        ),
        flush=True,
    )
    try:
        await stop_event.wait()
    finally:
        await agent.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Per-pod isolated PTY/tmux session agent (port 7682).")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=AGENT_DEFAULT_PORT)
    parser.add_argument("--scratch-dir", default=os.environ.get("NEXUS_SCRATCH_DIR") or None)
    parser.add_argument("--work-dir", default=os.environ.get("NEXUS_WORK_DIR") or None)
    parser.add_argument("--workspace-template", default=None)
    parser.add_argument("--secret-file", default=os.environ.get("NEXUS_AGENT_SECRET_FILE") or None)
    parser.add_argument("--backend", choices=("auto", "local-tmux", "local-pty"), default="auto")
    parser.add_argument(
        "--agent-mode",
        dest="codex_mode",
        choices=("pod", "tab"),
        default=os.environ.get("NEXUS_CODEX_MODE", "pod"),
    )
    parser.add_argument("--gateway-url", default=os.environ.get("NEXUS_GATEWAY_URL", ""))
    parser.add_argument(
        "--gateway-loopback-port",
        type=int,
        default=int(os.environ.get("NEXUS_GATEWAY_LOOPBACK_PORT", str(DEFAULT_LOOPBACK_PORT))),
    )
    parser.add_argument("--allowed-git-host", default=os.environ.get("NEXUS_ALLOWED_GIT_HOST", ""))
    parser.add_argument(
        "--route-tier",
        choices=("hosted", "self-hosted"),
        default=os.environ.get("NEXUS_ROUTE_TIER", "hosted"),
    )
    args = parser.parse_args(argv)
    return asyncio.run(_run_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
