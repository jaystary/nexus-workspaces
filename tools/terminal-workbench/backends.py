# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Runtime backends and standing warm-pool manager for per-person isolated terminal slots."""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
from collections import deque
from dataclasses import dataclass, field
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import secrets
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import time
from typing import Callable, Mapping

DEFAULT_COLS = 120
DEFAULT_ROWS = 36
REPLAY_BUFFER_MAX_BYTES = 65536


@dataclass
class SlotHandle:
    """An isolated OS execution sandbox (either idle in the warm pool or bound to one session)."""

    slot_id: str
    backend: str
    root_dir: Path
    home_dir: Path
    workspace_dir: Path
    tmp_dir: Path
    socket_path: Path | None
    created_at: float
    owner_sub_hash: str | None = None
    session_id: str | None = None
    claimed_at: float | None = None
    pod_name: str | None = None
    namespace: str | None = None
    # Internal fields for fallback local-pty backend (unused in local-tmux).
    _pty_master_fd: int | None = field(default=None, repr=False)
    _pty_proc: subprocess.Popen[bytes] | None = field(default=None, repr=False)
    _replay_buf: bytearray = field(default_factory=bytearray, repr=False)
    _subscribers: set[Callable[[bytes], None]] = field(default_factory=set, repr=False)
    _exit_callbacks: set[Callable[[], None]] = field(default_factory=set, repr=False)
    _loop_registered: bool = field(default=False, repr=False)
    _exited: bool = field(default=False, repr=False)

    def isolation_metadata(self, label_prefix: str = "nexus.workspace") -> dict[str, object]:
        return {
            "slot_id": self.slot_id,
            "backend": self.backend,
            "owner_sub_hash": self.owner_sub_hash,
            "tmux_socket": str(self.socket_path) if self.socket_path else None,
            "scratch_mode": "0700",
            "pod_name": self.pod_name,
            "namespace": self.namespace,
            "label_prefix": label_prefix,
            "restricted_pss": {
                "runAsNonRoot": True,
                "readOnlyRootFilesystem": True,
                "allowPrivilegeEscalation": False,
                "capabilitiesDrop": ["ALL"],
                "seccompProfile": "RuntimeDefault",
                "automountServiceAccountToken": False,
            },
            "signing_keys_mounted": 0,
            "cross_user_sharing": False,
        }


class ClientAttachment(ABC):
    """Bidirectional live PTY attachment for a single WebSocket client (browser or CLI)."""

    @abstractmethod
    async def write(self, data: bytes) -> None:
        """Writes raw bytes into the attached terminal PTY."""

    @abstractmethod
    async def resize(self, cols: int, rows: int) -> None:
        """Updates PTY window size and triggers SIGWINCH inside the session."""

    @abstractmethod
    async def detach(self) -> None:
        """Detaches ONLY this client without killing the underlying persistent session."""


class RuntimeBackend(ABC):
    """Unified runtime interface shared by local-tmux, local-pty, and Kubernetes warm-pool backends."""

    backend_name: str = "abstract"

    @abstractmethod
    async def start(self) -> None:
        """Initializes backend state and pre-warms initial warm-pool slots."""

    @abstractmethod
    async def shutdown(self) -> None:
        """Tears down all active and warm slots cleanly."""

    @abstractmethod
    async def claim_slot(
        self,
        owner_sub_hash: str,
        session_id: str,
    ) -> tuple[SlotHandle, bool, float]:
        """Atomically claims a clean slot. Returns `(slot, warm_hit, latency_ms)`."""

    @abstractmethod
    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
    ) -> tuple[SlotHandle, bool, float]:
        """Atomically swaps a tainted slot for a fresh warm slot and wipes the old slot."""

    @abstractmethod
    async def destroy_slot(self, slot: SlotHandle) -> None:
        """Destroys a claimed or warm slot and wipes all scratch state."""

    @abstractmethod
    async def attach_client(
        self,
        slot: SlotHandle,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
        cols: int = DEFAULT_COLS,
        rows: int = DEFAULT_ROWS,
    ) -> ClientAttachment:
        """Attaches a live client (Browser or native CLI) to an active slot."""

    @abstractmethod
    def pool_telemetry(self) -> dict[str, object]:
        """Returns current warm-pool readiness and claim latency metrics."""

    async def refresh_pool_telemetry(self) -> dict[str, object]:
        """Returns up-to-date warm-pool telemetry (live-refreshed by Kubernetes backend)."""
        return self.pool_telemetry()

    async def check_ready(self) -> bool:
        """Returns True when the backend is ready to serve session requests."""
        return True

    async def reconcile(self, active_slot_ids: set[str], snapshot_at: float | None = None) -> None:
        """Periodic maintenance hook (reaps failed/orphaned warm or claimed slots and replenishes pool)."""
        del active_slot_ids, snapshot_at
        return None


def _copy_clean_template(template_dir: Path | None, dest_workspace: Path, *, chmod_root: bool = True) -> None:
    """Copies clean template workspace files without following symlinks outside template_dir."""
    if template_dir is None or not template_dir.is_dir():
        return
    resolved_root = template_dir.resolve()
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if not (cur / d).is_symlink())
        rel = cur.relative_to(resolved_root)
        target_dir = dest_workspace / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        if chmod_root or rel != Path("."):
            os.chmod(target_dir, 0o700)
        for name in sorted(filenames):
            src = cur / name
            if src.is_symlink() or not src.is_file():
                continue
            dst = target_dir / name
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)


def _resolve_writable_work_dir(work_dir: Path | None) -> Path | None:
    """Returns resolved `work_dir` when it is an existing writable non-symlink directory, else None."""
    if work_dir is None:
        return None
    try:
        if os.path.lexists(work_dir) and work_dir.is_symlink():
            return None
        resolved = work_dir.resolve()
        if not resolved.exists():
            resolved.mkdir(parents=True, exist_ok=True)
        if resolved.is_dir() and not resolved.is_symlink() and os.access(resolved, os.W_OK | os.X_OK):
            return resolved
    except OSError:
        return None
    return None


def _ensure_workspace_symlink(home_dir: Path, work_dir: Path) -> None:
    """Creates convenience `~/workspace -> <work_dir>` when `~/workspace` does not yet exist."""
    link_path = home_dir / "workspace"
    try:
        if not os.path.lexists(link_path):
            os.symlink(str(work_dir), str(link_path))
    except OSError:
        pass


def _sanitized_sandbox_env(
    slot_id: str,
    home_dir: Path,
    tmp_dir: Path,
    workspace_dir: Path,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Builds a minimal credential-free environment for warm/claimed sandbox shells."""
    safe_path = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    env = {
        "PATH": safe_path,
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "PWD": str(workspace_dir),
        "NEXUS_WORK_DIR": str(workspace_dir),
        "XDG_CONFIG_HOME": str(home_dir / ".config"),
        "XDG_CACHE_HOME": str(tmp_dir / ".cache"),
        "PI_CODING_AGENT_DIR": str(home_dir / ".pi"),
        "CODEX_HOME": str(home_dir / ".codex"),
        "PS1": "nexus:\\w$ ",
        "BASH_SILENCE_DEPRECATION_WARNING": "1",
        "NEXUS_SLOT_ID": slot_id,
        "NEXUS_SANDBOX": "isolated",
    }
    node_opts = os.environ.get("NODE_OPTIONS", "").strip()
    if node_opts and re.fullmatch(r"--max-old-space-size=[0-9]{2,5}", node_opts):
        env["NODE_OPTIONS"] = node_opts
    if extra_env:
        for k, v in extra_env.items():
            ks, vs = str(k), str(v)
            if ks and "\x00" not in ks and "=" not in ks and "\x00" not in vs:
                env[ks] = vs
    return env


def _select_shell_argv() -> list[str]:
    bash = shutil.which("bash")
    if bash:
        return [bash, "--norc", "--noprofile", "-i"]
    return ["/bin/sh", "-i"]


def _set_pty_winsize(fd: int, cols: int, rows: int) -> None:
    clamped_cols = max(20, min(500, int(cols)))
    clamped_rows = max(5, min(200, int(rows)))
    winsize = struct.pack("HHHH", clamped_rows, clamped_cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def _make_ctty_preexec(slave_fd: int) -> Callable[[], None]:
    def _preexec() -> None:
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    return _preexec


class _TmuxClientAttachment(ClientAttachment):
    """Attaches a dedicated PTY running `tmux -S <sock> attach-session -t main`."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        master_fd: int,
        proc: subprocess.Popen[bytes],
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._loop = loop
        self._master_fd = master_fd
        self._proc = proc
        self._on_output = on_output
        self._on_exit = on_exit
        self._detached = False
        os.set_blocking(master_fd, False)
        self._loop.add_reader(master_fd, self._handle_readable)

    def _handle_readable(self) -> None:
        if self._detached:
            return
        try:
            data = os.read(self._master_fd, 16384)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.EBADF):
                data = b""
            else:
                return
        if not data:
            self._cleanup_reader()
            self._on_exit()
            return
        self._on_output(data)

    def _cleanup_reader(self) -> None:
        if self._master_fd >= 0:
            try:
                self._loop.remove_reader(self._master_fd)
            except Exception:  # noqa: BLE001
                pass

    async def write(self, data: bytes) -> None:
        if self._detached or not data or self._master_fd < 0:
            return
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            try:
                written = os.write(self._master_fd, view[offset:])
                offset += written
            except BlockingIOError:
                await asyncio.sleep(0.002)
            except OSError:
                break

    async def resize(self, cols: int, rows: int) -> None:
        if self._detached or self._master_fd < 0:
            return
        try:
            _set_pty_winsize(self._master_fd, cols, rows)
            if self._proc.poll() is None:
                os.kill(self._proc.pid, signal.SIGWINCH)
        except OSError:
            pass

    async def detach(self) -> None:
        if self._detached:
            return
        self._detached = True
        self._cleanup_reader()
        if self._master_fd >= 0:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = -1
        if self._proc.poll() is None:
            try:
                self._proc.terminate()
            except OSError:
                pass
            try:
                await asyncio.to_thread(self._proc.wait, 1.5)
            except subprocess.TimeoutExpired:
                try:
                    self._proc.kill()
                    await asyncio.to_thread(self._proc.wait, 1.0)
                except Exception:  # noqa: BLE001
                    pass


class LocalTmuxBackend(RuntimeBackend):
    """Real OS PTY backend running one isolated `tmux -S <sock>` server per warm/claimed slot."""

    backend_name = "local-tmux"

    def __init__(
        self,
        *,
        warm_pool_size: int = 3,
        state_dir: Path | None = None,
        workspace_template: Path | None = None,
        work_dir: Path | None = None,
    ) -> None:
        self._tmux_bin = shutil.which("tmux")
        if not self._tmux_bin:
            raise RuntimeError("tmux binary is required for local-tmux backend")
        self.warm_pool_size = max(0, int(warm_pool_size))
        self.workspace_template = workspace_template.resolve() if workspace_template else None
        self.work_dir = _resolve_writable_work_dir(work_dir)
        self._owns_state_dir = state_dir is None
        if state_dir is None:
            self.state_dir = Path(tempfile.mkdtemp(prefix="nexus-wb-"))
        else:
            self.state_dir = state_dir.resolve()
            self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)

        # macOS Unix domain sockets have a 104-byte SUN_LEN limit; keep socket dir short & 0700.
        self._owns_sock_dir = False
        candidate_sock = self.state_dir / "sock"
        if len(str(candidate_sock)) > 62:
            short_base = Path("/tmp") if Path("/tmp").is_dir() else Path(tempfile.gettempdir())
            self._sock_dir = Path(tempfile.mkdtemp(prefix="nwb-", dir=str(short_base)))
            self._owns_sock_dir = True
        else:
            self._sock_dir = candidate_sock
            self._sock_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._sock_dir, 0o700)

        self._lock = asyncio.Lock()
        self._warm_queue: deque[SlotHandle] = deque()
        self._provisioning = 0
        self._claim_latencies_ms: deque[float] = deque(maxlen=64)
        self._shutting_down = False
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def _spawn_warm_slot_sync(self, extra_env: Mapping[str, str] | None = None) -> SlotHandle:
        assert self._tmux_bin is not None
        slot_id = secrets.token_hex(6)
        root_dir = self.state_dir / f"slot-{slot_id}"
        home_dir = root_dir / "home"
        tmp_dir = root_dir / "tmp"
        shared_work = _resolve_writable_work_dir(self.work_dir)
        if shared_work is not None:
            workspace_dir = shared_work
            for d in (root_dir, home_dir, home_dir / ".codex", tmp_dir):
                d.mkdir(parents=True, exist_ok=True)
                os.chmod(d, 0o700)
            _ensure_workspace_symlink(home_dir, shared_work)
        else:
            workspace_dir = home_dir / "workspace"
            for d in (root_dir, home_dir, home_dir / ".codex", workspace_dir, tmp_dir):
                d.mkdir(parents=True, exist_ok=True)
                os.chmod(d, 0o700)

        sock_path = self._sock_dir / f"s-{slot_id}.sock"
        env = _sanitized_sandbox_env(slot_id, home_dir, tmp_dir, workspace_dir, extra_env=extra_env)
        shell_argv = _select_shell_argv()

        cmd = [
            self._tmux_bin,
            "-S",
            str(sock_path),
            "-f",
            "/dev/null",
            "new-session",
            "-d",
            "-s",
            "main",
            "-c",
            str(workspace_dir),
            "-x",
            str(DEFAULT_COLS),
            "-y",
            str(DEFAULT_ROWS),
            *shell_argv,
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            shutil.rmtree(root_dir, ignore_errors=True)
            raise RuntimeError(f"failed to start tmux warm slot: {res.stderr.strip()}")

        # Apply clean non-intrusive tmux server options in one atomic invocation.
        cfg_cmd = [
            self._tmux_bin,
            "-S",
            str(sock_path),
            "set-option",
            "-g",
            "status",
            "off",
            ";",
            "set-option",
            "-g",
            "history-limit",
            "4000",
            ";",
            "set-option",
            "-g",
            "window-size",
            "latest",
            ";",
            "set-option",
            "-g",
            "escape-time",
            "10",
            ";",
            "set-option",
            "-g",
            "default-terminal",
            "xterm-256color",
        ]
        subprocess.run(cfg_cmd, env=env, capture_output=True, text=True, timeout=5)
        try:
            os.chmod(sock_path, 0o600)
        except OSError:
            pass

        return SlotHandle(
            slot_id=slot_id,
            backend=self.backend_name,
            root_dir=root_dir,
            home_dir=home_dir,
            workspace_dir=workspace_dir,
            tmp_dir=tmp_dir,
            socket_path=sock_path,
            created_at=time.time(),
        )

    def _bind_slot_sync(
        self,
        slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
        extra_env: Mapping[str, str] | None = None,
    ) -> None:
        slot.owner_sub_hash = owner_sub_hash
        slot.session_id = session_id
        slot.claimed_at = time.time()
        _copy_clean_template(
            self.workspace_template,
            slot.workspace_dir,
            chmod_root=self.work_dir is None or slot.workspace_dir != self.work_dir,
        )
        # Stamp non-sensitive session identity env inside tmux server (fast ~3-5 ms).
        assert self._tmux_bin is not None
        if slot.socket_path is not None:
            env = _sanitized_sandbox_env(slot.slot_id, slot.home_dir, slot.tmp_dir, slot.workspace_dir, extra_env=extra_env)
            tmux_args = [
                self._tmux_bin,
                "-S",
                str(slot.socket_path),
                "set-environment",
                "-g",
                "NEXUS_OWNER_HASH",
                owner_sub_hash,
                ";",
                "set-environment",
                "-g",
                "NEXUS_SESSION_ID",
                session_id,
            ]
            if extra_env:
                for ek, ev in extra_env.items():
                    tmux_args.extend([";", "set-environment", "-g", ek, ev])
            subprocess.run(tmux_args, env=env, capture_output=True, timeout=5)

    def update_slot_env_sync(self, slot: SlotHandle, extra_env: Mapping[str, str]) -> None:
        """Updates tmux server environment variables on an active slot without leaking across sessions."""
        assert self._tmux_bin is not None
        if slot.socket_path is None or not extra_env:
            return
        env = _sanitized_sandbox_env(slot.slot_id, slot.home_dir, slot.tmp_dir, slot.workspace_dir, extra_env=extra_env)
        tmux_args = [self._tmux_bin, "-S", str(slot.socket_path)]
        first = True
        for ek, ev in extra_env.items():
            if not first:
                tmux_args.append(";")
            first = False
            tmux_args.extend(["set-environment", "-g", ek, ev])
        subprocess.run(tmux_args, env=env, capture_output=True, timeout=5)

    def _destroy_slot_sync(self, slot: SlotHandle) -> None:
        assert self._tmux_bin is not None
        if slot.socket_path is not None:
            try:
                subprocess.run(
                    [self._tmux_bin, "-S", str(slot.socket_path), "kill-server"],
                    capture_output=True,
                    timeout=5,
                )
            except Exception:  # noqa: BLE001
                pass
            try:
                slot.socket_path.unlink(missing_ok=True)
            except OSError:
                pass
        shutil.rmtree(slot.root_dir, ignore_errors=True)

    async def start(self) -> None:
        if self.warm_pool_size <= 0:
            return
        tasks = [asyncio.to_thread(self._spawn_warm_slot_sync) for _ in range(self.warm_pool_size)]
        slots = await asyncio.gather(*tasks)
        async with self._lock:
            for s in slots:
                self._warm_queue.append(s)

    def _schedule_replenish(self) -> None:
        if self._shutting_down or self.warm_pool_size <= 0:
            return
        task = asyncio.create_task(self._replenish_once())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _replenish_once(self) -> None:
        while not self._shutting_down:
            async with self._lock:
                deficit = self.warm_pool_size - (len(self._warm_queue) + self._provisioning)
                if deficit <= 0:
                    return
                self._provisioning += 1
            try:
                slot = await asyncio.to_thread(self._spawn_warm_slot_sync)
            except Exception:  # noqa: BLE001
                async with self._lock:
                    self._provisioning = max(0, self._provisioning - 1)
                return
            async with self._lock:
                self._provisioning = max(0, self._provisioning - 1)
                if self._shutting_down or len(self._warm_queue) >= self.warm_pool_size:
                    await asyncio.to_thread(self._destroy_slot_sync, slot)
                    return
                self._warm_queue.append(slot)

    async def claim_slot(
        self,
        owner_sub_hash: str,
        session_id: str,
        *,
        extra_env: Mapping[str, str] | None = None,
    ) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        warm_hit = False
        slot: SlotHandle | None = None
        if not extra_env:
            async with self._lock:
                if self._warm_queue:
                    slot = self._warm_queue.popleft()
                    warm_hit = True
        if slot is None:
            slot = await asyncio.to_thread(self._spawn_warm_slot_sync, extra_env)
        await asyncio.to_thread(self._bind_slot_sync, slot, owner_sub_hash, session_id, extra_env)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._claim_latencies_ms.append(latency_ms)
        self._schedule_replenish()
        return slot, warm_hit, latency_ms

    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
        *,
        extra_env: Mapping[str, str] | None = None,
    ) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        warm_hit = False
        new_slot: SlotHandle | None = None
        if not extra_env:
            async with self._lock:
                if self._warm_queue:
                    new_slot = self._warm_queue.popleft()
                    warm_hit = True
        if new_slot is None:
            new_slot = await asyncio.to_thread(self._spawn_warm_slot_sync, extra_env)
        # Bind fresh slot AND destroy tainted old slot + scratch dir immediately before returning.
        await asyncio.gather(
            asyncio.to_thread(self._bind_slot_sync, new_slot, owner_sub_hash, session_id, extra_env),
            asyncio.to_thread(self._destroy_slot_sync, old_slot),
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._claim_latencies_ms.append(latency_ms)
        self._schedule_replenish()
        return new_slot, warm_hit, latency_ms

    async def destroy_slot(self, slot: SlotHandle) -> None:
        await asyncio.to_thread(self._destroy_slot_sync, slot)

    async def attach_client(
        self,
        slot: SlotHandle,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
        cols: int = DEFAULT_COLS,
        rows: int = DEFAULT_ROWS,
    ) -> ClientAttachment:
        assert self._tmux_bin is not None
        if slot.socket_path is None:
            raise RuntimeError("tmux slot missing socket path")
        master_fd, slave_fd = pty.openpty()
        try:
            _set_pty_winsize(slave_fd, cols, rows)
            env = _sanitized_sandbox_env(slot.slot_id, slot.home_dir, slot.tmp_dir, slot.workspace_dir)
            if slot.owner_sub_hash:
                env["NEXUS_OWNER_HASH"] = slot.owner_sub_hash
            if slot.session_id:
                env["NEXUS_SESSION_ID"] = slot.session_id
            proc = subprocess.Popen(
                [self._tmux_bin, "-S", str(slot.socket_path), "attach-session", "-t", "main"],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                cwd=str(slot.workspace_dir),
                close_fds=True,
                preexec_fn=_make_ctty_preexec(slave_fd),
            )
        except Exception:
            os.close(master_fd)
            os.close(slave_fd)
            raise
        os.close(slave_fd)
        loop = asyncio.get_running_loop()
        return _TmuxClientAttachment(loop, master_fd, proc, on_output, on_exit)

    def pool_telemetry(self) -> dict[str, object]:
        avg_ms = (
            round(sum(self._claim_latencies_ms) / len(self._claim_latencies_ms), 2)
            if self._claim_latencies_ms
            else 0.0
        )
        return {
            "backend": self.backend_name,
            "warm_pool_size": self.warm_pool_size,
            "warm_ready": len(self._warm_queue),
            "warm_provisioning": self._provisioning,
            "avg_claim_ms": avg_ms,
        }

    async def shutdown(self) -> None:
        self._shutting_down = True
        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        async with self._lock:
            remaining = list(self._warm_queue)
            self._warm_queue.clear()
        for slot in remaining:
            await asyncio.to_thread(self._destroy_slot_sync, slot)
        if self._owns_sock_dir:
            shutil.rmtree(self._sock_dir, ignore_errors=True)
        if self._owns_state_dir:
            shutil.rmtree(self.state_dir, ignore_errors=True)


class _PtyFanoutAttachment(ClientAttachment):
    """Subscribes one client to a persistent master PTY (fallback backend when tmux is absent)."""

    def __init__(
        self,
        slot: SlotHandle,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
    ) -> None:
        self._slot = slot
        self._on_output = on_output
        self._on_exit = on_exit
        self._detached = False
        slot._subscribers.add(on_output)
        slot._exit_callbacks.add(on_exit)
        if slot._replay_buf:
            on_output(bytes(slot._replay_buf))
        if slot._exited:
            on_exit()

    async def write(self, data: bytes) -> None:
        fd = self._slot._pty_master_fd
        if self._detached or fd is None or fd < 0 or not data:
            return
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            try:
                written = os.write(fd, view[offset:])
                if written <= 0:
                    break
                offset += written
            except BlockingIOError:
                await asyncio.sleep(0.002)
            except OSError:
                break

    async def resize(self, cols: int, rows: int) -> None:
        fd = self._slot._pty_master_fd
        proc = self._slot._pty_proc
        if self._detached or fd is None or fd < 0:
            return
        try:
            _set_pty_winsize(fd, cols, rows)
            if proc is not None and proc.poll() is None:
                os.killpg(os.getpgid(proc.pid), signal.SIGWINCH)
        except OSError:
            pass

    async def detach(self) -> None:
        if self._detached:
            return
        self._detached = True
        self._slot._subscribers.discard(self._on_output)
        self._slot._exit_callbacks.discard(self._on_exit)


class LocalPtyBackend(RuntimeBackend):
    """Persistent OS PTY fallback backend when `tmux` binary is not present on the host."""

    backend_name = "local-pty"

    def __init__(
        self,
        *,
        warm_pool_size: int = 3,
        state_dir: Path | None = None,
        workspace_template: Path | None = None,
        work_dir: Path | None = None,
    ) -> None:
        self.warm_pool_size = max(0, int(warm_pool_size))
        self.workspace_template = workspace_template.resolve() if workspace_template else None
        self.work_dir = _resolve_writable_work_dir(work_dir)
        self._owns_state_dir = state_dir is None
        if state_dir is None:
            self.state_dir = Path(tempfile.mkdtemp(prefix="nexus-wb-pty-"))
        else:
            self.state_dir = state_dir.resolve()
            self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._lock = asyncio.Lock()
        self._warm_queue: deque[SlotHandle] = deque()
        self._provisioning = 0
        self._claim_latencies_ms: deque[float] = deque(maxlen=64)
        self._shutting_down = False
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def _register_slot_reader(self, slot: SlotHandle) -> None:
        if slot._loop_registered or slot._pty_master_fd is None:
            return
        loop = asyncio.get_running_loop()
        fd = slot._pty_master_fd
        os.set_blocking(fd, False)

        def _on_read() -> None:
            try:
                chunk = os.read(fd, 16384)
            except BlockingIOError:
                return
            except OSError:
                chunk = b""
            if not chunk:
                try:
                    loop.remove_reader(fd)
                except Exception:  # noqa: BLE001
                    pass
                slot._loop_registered = False
                slot._exited = True
                if slot._pty_proc is not None and slot._pty_proc.poll() is None:
                    try:
                        slot._pty_proc.wait(timeout=0.05)
                    except Exception:  # noqa: BLE001
                        pass
                for exit_cb in list(slot._exit_callbacks):
                    try:
                        exit_cb()
                    except Exception:  # noqa: BLE001
                        pass
                return
            slot._replay_buf.extend(chunk)
            if len(slot._replay_buf) > REPLAY_BUFFER_MAX_BYTES:
                del slot._replay_buf[: len(slot._replay_buf) - REPLAY_BUFFER_MAX_BYTES]
            for cb in list(slot._subscribers):
                try:
                    cb(chunk)
                except Exception:  # noqa: BLE001
                    pass

        loop.add_reader(fd, _on_read)
        slot._loop_registered = True

    def _spawn_warm_slot_sync(self, extra_env: Mapping[str, str] | None = None) -> SlotHandle:
        slot_id = secrets.token_hex(6)
        root_dir = self.state_dir / f"slot-{slot_id}"
        home_dir = root_dir / "home"
        tmp_dir = root_dir / "tmp"
        shared_work = _resolve_writable_work_dir(self.work_dir)
        if shared_work is not None:
            workspace_dir = shared_work
            for d in (root_dir, home_dir, home_dir / ".codex", tmp_dir):
                d.mkdir(parents=True, exist_ok=True)
                os.chmod(d, 0o700)
            _ensure_workspace_symlink(home_dir, shared_work)
        else:
            workspace_dir = home_dir / "workspace"
            for d in (root_dir, home_dir, home_dir / ".codex", workspace_dir, tmp_dir):
                d.mkdir(parents=True, exist_ok=True)
                os.chmod(d, 0o700)
        master_fd, slave_fd = pty.openpty()
        try:
            _set_pty_winsize(slave_fd, DEFAULT_COLS, DEFAULT_ROWS)
            env = _sanitized_sandbox_env(slot_id, home_dir, tmp_dir, workspace_dir, extra_env=extra_env)
            proc = subprocess.Popen(
                _select_shell_argv(),
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                cwd=str(workspace_dir),
                close_fds=True,
                preexec_fn=_make_ctty_preexec(slave_fd),
            )
        except Exception:
            os.close(master_fd)
            os.close(slave_fd)
            shutil.rmtree(root_dir, ignore_errors=True)
            raise
        os.close(slave_fd)
        return SlotHandle(
            slot_id=slot_id,
            backend=self.backend_name,
            root_dir=root_dir,
            home_dir=home_dir,
            workspace_dir=workspace_dir,
            tmp_dir=tmp_dir,
            socket_path=None,
            created_at=time.time(),
            _pty_master_fd=master_fd,
            _pty_proc=proc,
        )

    def _destroy_slot_sync(self, slot: SlotHandle) -> None:
        if slot._pty_master_fd is not None and slot._pty_master_fd >= 0:
            try:
                os.close(slot._pty_master_fd)
            except OSError:
                pass
            slot._pty_master_fd = -1
        if slot._pty_proc is not None and slot._pty_proc.poll() is None:
            try:
                os.killpg(os.getpgid(slot._pty_proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    slot._pty_proc.kill()
                except OSError:
                    pass
            try:
                slot._pty_proc.wait(timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(slot.root_dir, ignore_errors=True)

    async def start(self) -> None:
        if self.warm_pool_size <= 0:
            return
        slots = await asyncio.gather(*[asyncio.to_thread(self._spawn_warm_slot_sync) for _ in range(self.warm_pool_size)])
        async with self._lock:
            for s in slots:
                self._register_slot_reader(s)
                self._warm_queue.append(s)

    def _schedule_replenish(self) -> None:
        if self._shutting_down or self.warm_pool_size <= 0:
            return
        task = asyncio.create_task(self._replenish_once())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _replenish_once(self) -> None:
        while not self._shutting_down:
            async with self._lock:
                deficit = self.warm_pool_size - (len(self._warm_queue) + self._provisioning)
                if deficit <= 0:
                    return
                self._provisioning += 1
            try:
                slot = await asyncio.to_thread(self._spawn_warm_slot_sync)
            except Exception:  # noqa: BLE001
                async with self._lock:
                    self._provisioning = max(0, self._provisioning - 1)
                return
            async with self._lock:
                self._provisioning = max(0, self._provisioning - 1)
                if self._shutting_down or len(self._warm_queue) >= self.warm_pool_size:
                    await asyncio.to_thread(self._destroy_slot_sync, slot)
                    return
                self._register_slot_reader(slot)
                self._warm_queue.append(slot)

    async def claim_slot(
        self,
        owner_sub_hash: str,
        session_id: str,
        *,
        extra_env: Mapping[str, str] | None = None,
    ) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        warm_hit = False
        slot: SlotHandle | None = None
        if not extra_env:
            async with self._lock:
                if self._warm_queue:
                    slot = self._warm_queue.popleft()
                    warm_hit = True
        if slot is None:
            slot = await asyncio.to_thread(self._spawn_warm_slot_sync, extra_env)
            self._register_slot_reader(slot)
        slot.owner_sub_hash = owner_sub_hash
        slot.session_id = session_id
        slot.claimed_at = time.time()
        await asyncio.to_thread(
            _copy_clean_template,
            self.workspace_template,
            slot.workspace_dir,
            chmod_root=self.work_dir is None or slot.workspace_dir != self.work_dir,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._claim_latencies_ms.append(latency_ms)
        self._schedule_replenish()
        return slot, warm_hit, latency_ms

    async def reset_slot(
        self,
        old_slot: SlotHandle,
        owner_sub_hash: str,
        session_id: str,
        *,
        extra_env: Mapping[str, str] | None = None,
    ) -> tuple[SlotHandle, bool, float]:
        t0 = time.perf_counter()
        warm_hit = False
        new_slot: SlotHandle | None = None
        if not extra_env:
            async with self._lock:
                if self._warm_queue:
                    new_slot = self._warm_queue.popleft()
                    warm_hit = True
        if new_slot is None:
            new_slot = await asyncio.to_thread(self._spawn_warm_slot_sync, extra_env)
            self._register_slot_reader(new_slot)
        new_slot.owner_sub_hash = owner_sub_hash
        new_slot.session_id = session_id
        new_slot.claimed_at = time.time()
        if old_slot._loop_registered and old_slot._pty_master_fd is not None and old_slot._pty_master_fd >= 0:
            try:
                asyncio.get_running_loop().remove_reader(old_slot._pty_master_fd)
            except Exception:  # noqa: BLE001
                pass
            old_slot._loop_registered = False
        await asyncio.gather(
            asyncio.to_thread(
                _copy_clean_template,
                self.workspace_template,
                new_slot.workspace_dir,
                chmod_root=self.work_dir is None or new_slot.workspace_dir != self.work_dir,
            ),
            asyncio.to_thread(self._destroy_slot_sync, old_slot),
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._claim_latencies_ms.append(latency_ms)
        self._schedule_replenish()
        return new_slot, warm_hit, latency_ms

    async def destroy_slot(self, slot: SlotHandle) -> None:
        if slot._loop_registered and slot._pty_master_fd is not None and slot._pty_master_fd >= 0:
            try:
                asyncio.get_running_loop().remove_reader(slot._pty_master_fd)
            except Exception:  # noqa: BLE001
                pass
            slot._loop_registered = False
        await asyncio.to_thread(self._destroy_slot_sync, slot)

    async def attach_client(
        self,
        slot: SlotHandle,
        on_output: Callable[[bytes], None],
        on_exit: Callable[[], None],
        cols: int = DEFAULT_COLS,
        rows: int = DEFAULT_ROWS,
    ) -> ClientAttachment:
        self._register_slot_reader(slot)
        att = _PtyFanoutAttachment(slot, on_output, on_exit)
        await att.resize(cols, rows)
        return att

    def pool_telemetry(self) -> dict[str, object]:
        avg_ms = (
            round(sum(self._claim_latencies_ms) / len(self._claim_latencies_ms), 2)
            if self._claim_latencies_ms
            else 0.0
        )
        return {
            "backend": self.backend_name,
            "warm_pool_size": self.warm_pool_size,
            "warm_ready": len(self._warm_queue),
            "warm_provisioning": self._provisioning,
            "avg_claim_ms": avg_ms,
        }

    async def shutdown(self) -> None:
        self._shutting_down = True
        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        async with self._lock:
            remaining = list(self._warm_queue)
            self._warm_queue.clear()
        for slot in remaining:
            await self.destroy_slot(slot)
        if self._owns_state_dir:
            shutil.rmtree(self.state_dir, ignore_errors=True)
