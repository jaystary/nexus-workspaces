# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184)
"""Non-root authenticated `exec` channel and pure-Python `9p2000.L` server jailed to `/work`.

Security invariants:
  - Runs strictly as unprivileged UID (65532 in container): zero `sshd`, zero `sudo`,
    zero `chown`/`setuid`, zero static SSH keys in `/work`.
  - `exec` channel builds a sanitized credential-free environment (blocking loader/agent-secret
    overrides), jails `cwd` strictly inside `work_root`, terminates the entire child process
    group on client disconnect or exit, and registers tracked child PIDs so PID-1 orphan
    reaping never steals subprocess exit codes.
  - `9p2000.L` server re-resolves `os.path.realpath()` on parent and target for every operation,
    rejects `..` in symlink targets and any symlink/path escaping `work_root`, caps `Twalk`
    depth, refuses `Tmknod` (device nodes) and `UID`/`GID` `setattr`, strips setuid/setgid/sticky
    bits, caps `P9_MAX_MSIZE` strictly below `ws_protocol.MAX_FRAME_BYTES - 5`, and opens files
    with `O_NOFOLLOW`.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import signal
import stat
import struct
import subprocess
import termios
import threading
import time
from typing import Awaitable, Callable, Mapping

# ---------------------------------------------------------------------------
# Tracked child PID registry (prevents PID-1 SIGCHLD reaper from stealing exit codes)
# ---------------------------------------------------------------------------

_TRACKED_PIDS_LOCK = threading.Lock()
_TRACKED_CHILD_PIDS: set[int] = set()
_SPAWN_IN_PROGRESS: int = 0
_REAP_PENDING: bool = False


def begin_child_spawn() -> None:
    """Marks a child spawn in flight so the SIGCHLD orphan reaper defers until PID registration."""
    global _SPAWN_IN_PROGRESS
    with _TRACKED_PIDS_LOCK:
        _SPAWN_IN_PROGRESS += 1


def end_child_spawn(pid: int | None = None) -> None:
    """Registers `pid` (if provided), clears spawn guard atomically, and retries any deferred reap (L-f)."""
    global _SPAWN_IN_PROGRESS, _REAP_PENDING
    should_reap = False
    with _TRACKED_PIDS_LOCK:
        if pid is not None and pid > 0:
            _TRACKED_CHILD_PIDS.add(pid)
        _SPAWN_IN_PROGRESS = max(0, _SPAWN_IN_PROGRESS - 1)
        if _SPAWN_IN_PROGRESS == 0 and _REAP_PENDING:
            _REAP_PENDING = False
            should_reap = True
    if should_reap:
        reap_untracked_zombies()


def register_tracked_child(pid: int) -> None:
    if pid > 0:
        with _TRACKED_PIDS_LOCK:
            _TRACKED_CHILD_PIDS.add(pid)


def unregister_tracked_child(pid: int) -> None:
    if pid > 0:
        with _TRACKED_PIDS_LOCK:
            _TRACKED_CHILD_PIDS.discard(pid)


def reap_untracked_zombies() -> list[int]:
    """Reaps ONLY orphaned zombie children not owned by active `exec`/PTY tasks.

    Uses non-blocking lock acquisition so even synchronous signal-handler invocations
    can never self-deadlock on `_TRACKED_PIDS_LOCK` (R2-H1), and sets `_REAP_PENDING`
    when deferred during a spawn or lock contention so `end_child_spawn()` retries (L-f).
    """
    global _REAP_PENDING
    if not _TRACKED_PIDS_LOCK.acquire(blocking=False):
        _REAP_PENDING = True
        return []
    try:
        if _SPAWN_IN_PROGRESS > 0:
            _REAP_PENDING = True
            return []
        _REAP_PENDING = False
        tracked_snapshot = frozenset(_TRACKED_CHILD_PIDS)
    finally:
        _TRACKED_PIDS_LOCK.release()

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

    # Portable non-Linux fallback (macOS / BSD): peek with WNOWAIT before reaping.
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
            if not _TRACKED_PIDS_LOCK.acquire(blocking=False):
                break
            try:
                if _SPAWN_IN_PROGRESS > 0 or cand_pid in _TRACKED_CHILD_PIDS:
                    break
            finally:
                _TRACKED_PIDS_LOCK.release()
            try:
                got_pid, _ = os.waitpid(cand_pid, os.WNOHANG)
                if got_pid > 0:
                    reaped.append(got_pid)
                else:
                    break
            except (ChildProcessError, OSError):
                break
    return reaped


def _kill_process_group(pgid: int, sig: int) -> None:
    """Sends `sig` to the entire child process group, ignoring ESRCH/EPERM."""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


# ---------------------------------------------------------------------------
# Framed `exec` subprotocol (binary length-prefixed framing over Wisp or WS)
# Wire format: [length: uint32 BE][msg_type: uint8][payload: length-1 bytes]
# ---------------------------------------------------------------------------

EXEC_START = 0x01
EXEC_STDIN = 0x02
EXEC_STDIN_EOF = 0x03
EXEC_STDOUT = 0x04
EXEC_STDERR = 0x05
EXEC_RESIZE = 0x06
EXEC_SIGNAL = 0x07
EXEC_EXIT = 0x08
EXEC_ERROR = 0x09

MAX_EXEC_FRAME_BYTES = 512 * 1024  # 512 KiB max generic exec frame size (strictly below 1 MiB WS frame limit)
MAX_EXEC_INBOUND_BYTES = 64 * 1024  # 64 KiB cap per inbound exec packet/frame (matches 64-credit Wisp window — R5-M1)
MAX_EXEC_ARGV = 256
MAX_EXEC_ENV_VARS = 128
EXEC_STDIN_MAX_PACKETS = 256  # Generous packet slack above 64-packet Wisp window while strictly bounding queue (R4-M1)
EXEC_STDIN_MAX_FRAMES = 8192  # Generous sub-frame cap for multi-frame Wisp packets while blocking 1-byte bombs
EXEC_STDIN_MAX_BYTES = 8 * 1024 * 1024  # 8 MiB byte cap covering 64 x 64 KiB with 2x headroom (R4-M1)
EXEC_STDIN_STALL_TIMEOUT_SECONDS = 1.5  # Bounded stall timeout when a sender ignores flow-control credits


class BoundedExecInputQueue:
    """Packet-, frame-, and byte-bounded exec stdin queue with disconnect-aware backpressure (R3-M1 / R4-M1)."""

    def __init__(
        self,
        *,
        max_packets: int = EXEC_STDIN_MAX_PACKETS,
        max_frames: int = EXEC_STDIN_MAX_FRAMES,
        max_bytes: int = EXEC_STDIN_MAX_BYTES,
    ) -> None:
        self.max_packets = max(1, int(max_packets))
        self.max_frames = max(1, int(max_frames))
        self.max_bytes = max(MAX_EXEC_FRAME_BYTES, int(max_bytes))
        self._items: deque[tuple[tuple[int, bytes] | None, int]] = deque()
        self._queued_packets = 0
        self._queued_bytes = 0
        self._closed = False
        self._not_empty = asyncio.Event()
        self._not_full = asyncio.Event()
        self._not_full.set()

    def _can_fit(self, payload_len: int, pkt_credit: int) -> bool:
        if len(self._items) >= self.max_frames:
            return False
        if pkt_credit > 0 and self._queued_packets + pkt_credit > self.max_packets:
            return False
        if self._items and self._queued_bytes + payload_len > self.max_bytes:
            return False
        return True

    def _update_not_full(self) -> None:
        if (
            len(self._items) < self.max_frames
            and self._queued_packets < self.max_packets
            and self._queued_bytes < self.max_bytes
        ):
            self._not_full.set()
        else:
            self._not_full.clear()

    def empty(self) -> bool:
        return not self._items

    def free_bytes(self) -> int:
        return max(0, self.max_bytes - self._queued_bytes)

    def put_nowait(self, frame: tuple[int, bytes], pkt_credit: int = 0) -> None:
        if self._closed:
            return
        flen = len(frame[1])
        if not self._can_fit(flen, pkt_credit):
            self._not_full.clear()
            raise asyncio.QueueFull
        self._items.append((frame, pkt_credit))
        self._queued_packets += max(0, pkt_credit)
        self._queued_bytes += flen
        self._not_empty.set()
        self._update_not_full()

    async def put(
        self,
        frame: tuple[int, bytes],
        pkt_credit: int = 0,
        *,
        timeout: float = EXEC_STDIN_STALL_TIMEOUT_SECONDS,
        is_closed_fn: Callable[[], bool] | None = None,
    ) -> bool:
        flen = len(frame[1])
        deadline = time.monotonic() + timeout
        while not self._closed and not self._can_fit(flen, pkt_credit):
            if is_closed_fn is not None and is_closed_fn():
                return False
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise asyncio.QueueFull
            self._not_full.clear()
            try:
                await asyncio.wait_for(self._not_full.wait(), timeout=min(0.1, rem))
            except asyncio.TimeoutError:
                continue
        if self._closed:
            return False
        self._items.append((frame, pkt_credit))
        self._queued_packets += max(0, pkt_credit)
        self._queued_bytes += flen
        self._not_empty.set()
        self._update_not_full()
        return True

    def put_disconnect_nowait(self) -> None:
        self._closed = True
        self._items.append((None, 0))
        self._not_empty.set()
        self._not_full.set()

    async def get(self) -> tuple[tuple[int, bytes] | None, int]:
        while not self._items:
            self._not_empty.clear()
            await self._not_empty.wait()
        frame, pkt_credit = self._items.popleft()
        if pkt_credit > 0:
            self._queued_packets = max(0, self._queued_packets - pkt_credit)
        if frame is not None:
            self._queued_bytes = max(0, self._queued_bytes - len(frame[1]))
        if not self._items:
            self._not_empty.clear()
        self._update_not_full()
        return frame, pkt_credit

    def close(self) -> None:
        self._closed = True
        self._not_empty.set()
        self._not_full.set()

ALLOWED_EXEC_SIGNALS: dict[int, int] = {
    int(signal.SIGHUP): int(signal.SIGHUP),
    int(signal.SIGINT): int(signal.SIGINT),
    int(signal.SIGKILL): int(signal.SIGKILL),
    int(signal.SIGTERM): int(signal.SIGTERM),
}

FORBIDDEN_EXEC_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "NEXUS_AGENT_SECRET",
    "NEXUS_LEAKED_",
    "BASH_FUNC_",
)
FORBIDDEN_EXEC_ENV_EXACT: frozenset[str] = frozenset(
    {
        "IFS",
        "ENV",
        "BASH_ENV",
        "CDPATH",
        "GLOBIGNORE",
        "PYTHONINSPECT",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "KUBERNETES_SERVICE_HOST",
        "KUBERNETES_SERVICE_PORT",
    }
)


def encode_exec_frame(msg_type: int, payload: bytes = b"") -> bytes:
    """Encodes a single length-prefixed `exec` protocol frame."""
    body_len = 1 + len(payload)
    if body_len > MAX_EXEC_FRAME_BYTES:
        raise ValueError(f"exec frame length {body_len} exceeds max {MAX_EXEC_FRAME_BYTES}")
    return struct.pack("!IB", body_len, msg_type & 0xFF) + payload


class ExecFrameDecoder:
    """Incremental streaming decoder for binary length-prefixed `exec` frames."""

    def __init__(self, max_frame_bytes: int = MAX_EXEC_FRAME_BYTES) -> None:
        self._buf = bytearray()
        self._max_frame_bytes = max_frame_bytes

    def feed(self, data: bytes) -> list[tuple[int, bytes]]:
        if data:
            self._buf.extend(data)
        frames: list[tuple[int, bytes]] = []
        while len(self._buf) >= 4:
            (body_len,) = struct.unpack("!I", self._buf[:4])
            if body_len < 1 or body_len > self._max_frame_bytes:
                raise ValueError(f"invalid exec frame length: {body_len}")
            total = 4 + body_len
            if len(self._buf) < total:
                break
            msg_type = self._buf[4]
            payload = bytes(self._buf[5:total])
            del self._buf[:total]
            frames.append((msg_type, payload))
        return frames


def _is_within_root(candidate: Path, root_real: Path) -> bool:
    try:
        candidate.relative_to(root_real)
        return True
    except ValueError:
        return False


def _realpath_strict(path: Path) -> Path:
    """Resolves `path` with strict symlink-loop detection across Python 3.12–3.15."""
    try:
        return Path(os.path.realpath(path, strict=False))
    except (RuntimeError, OSError) as exc:
        raise PermissionError(f"path resolution refused: {exc}") from exc


def resolve_jailed_path(work_root: Path, requested: str | None, *, allow_missing_leaf: bool = False) -> Path:
    """Resolves `requested` strictly inside `work_root`, refusing `..`, symlink loops, or escapes."""
    root_real = Path(os.path.realpath(work_root))
    if requested is None or requested.strip() in ("", ".", "/work", "/work/"):
        return root_real

    raw = requested.strip()
    if "\x00" in raw:
        raise PermissionError("NUL byte in path refused")

    if raw.startswith("/work/"):
        rel_str = raw[len("/work/") :]
    elif raw.startswith("/"):
        cand_abs = Path(raw)
        try:
            rel_path = cand_abs.relative_to(root_real)
            rel_str = rel_path.as_posix()
        except ValueError as exc:
            raise PermissionError(f"path {raw!r} escapes jailed work directory") from exc
    else:
        rel_str = raw

    parts = [p for p in rel_str.split("/") if p and p != "."]
    cur = root_real
    for idx, comp in enumerate(parts):
        if comp == "..":
            if cur == root_real:
                raise PermissionError("path traversal above /work refused")
            cur = cur.parent
            continue
        nxt = cur / comp
        is_last = idx == len(parts) - 1
        try:
            is_link = nxt.is_symlink()
        except OSError as exc:
            raise PermissionError(f"cannot inspect path component: {exc}") from exc
        if is_link:
            try:
                target_real = nxt.resolve()
            except (RuntimeError, OSError) as exc:
                raise PermissionError(f"symlink loop or error refused: {exc}") from exc
            if not _is_within_root(target_real, root_real):
                raise PermissionError(f"symlink {comp!r} escapes jailed /work root")
            cur = target_real
            continue
        if not nxt.exists():
            if allow_missing_leaf and is_last:
                cur = nxt
                break
            raise FileNotFoundError(f"path not found inside /work: {requested!r}")
        try:
            resolved_nxt = nxt.resolve()
        except (RuntimeError, OSError) as exc:
            raise PermissionError(f"path resolution failed: {exc}") from exc
        if not _is_within_root(resolved_nxt, root_real):
            raise PermissionError("resolved path escapes jailed /work root")
        cur = resolved_nxt

    if not allow_missing_leaf:
        try:
            final_real = cur.resolve()
        except (RuntimeError, OSError) as exc:
            raise PermissionError(f"path resolution failed: {exc}") from exc
        if not _is_within_root(final_real, root_real):
            raise PermissionError("resolved path escapes jailed /work root")
        return final_real
    return cur


def build_exec_env(
    work_root: Path,
    slot_id: str,
    user_env: Mapping[str, object] | None = None,
    *,
    home_dir: Path | None = None,
    tmp_dir: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Builds a sanitized, secret-free execution environment merged with safe caller vars and trusted session env."""
    safe_home = home_dir.resolve() if home_dir is not None else work_root.resolve()
    safe_tmp = tmp_dir.resolve() if tmp_dir is not None else Path("/tmp")
    env: dict[str, str] = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(safe_home),
        "TMPDIR": str(safe_tmp),
        "PWD": str(work_root.resolve()),
        "NEXUS_SLOT_ID": slot_id,
        "NEXUS_SANDBOX": "isolated",
        "NEXUS_WORK_DIR": str(work_root.resolve()),
        "XDG_CONFIG_HOME": str(safe_home / ".config"),
        "XDG_CACHE_HOME": str(safe_tmp / ".cache"),
        "PI_CODING_AGENT_DIR": str(safe_home / ".pi"),
        "CODEX_HOME": str(safe_home / ".codex"),
    }
    node_opts = os.environ.get("NODE_OPTIONS", "").strip()
    if node_opts and re.fullmatch(r"--max-old-space-size=[0-9]{2,5}", node_opts):
        env["NODE_OPTIONS"] = node_opts
    if user_env:
        count = 0
        for raw_k, raw_v in user_env.items():
            if count >= MAX_EXEC_ENV_VARS:
                break
            key = str(raw_k)
            val = str(raw_v)
            if not key or "\x00" in key or "=" in key or "\x00" in val:
                continue
            upper = key.upper()
            if upper in FORBIDDEN_EXEC_ENV_EXACT:
                continue
            if any(upper.startswith(pfx) for pfx in FORBIDDEN_EXEC_ENV_PREFIXES):
                continue
            env[key] = val
            count += 1
    # Apply trusted session-scoped variables AFTER user_env so caller cannot spoof Git author or credential channel.
    if extra_env:
        for raw_k, raw_v in extra_env.items():
            key = str(raw_k)
            val = str(raw_v)
            if not key or "\x00" in key or "=" in key or "\x00" in val:
                continue
            env[key] = val
    return env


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


async def run_exec_channel(
    work_root: Path,
    slot_id: str,
    recv_frame: Callable[[], Awaitable[tuple[int, bytes] | None]],
    send_frame: Callable[[int, bytes], Awaitable[None]],
    *,
    home_dir: Path | None = None,
    tmp_dir: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> None:
    """Executes one non-root remote command over framed `exec` callbacks (supports pipe & PTY)."""
    first = await recv_frame()
    if first is None:
        return
    msg_type, payload = first
    if msg_type != EXEC_START:
        await send_frame(EXEC_ERROR, b"expected EXEC_START as first frame")
        return

    try:
        spec = json.loads(payload.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        await send_frame(EXEC_ERROR, f"invalid EXEC_START JSON: {exc}".encode("utf-8"))
        return

    if not isinstance(spec, dict):
        await send_frame(EXEC_ERROR, b"EXEC_START payload must be a JSON object")
        return

    raw_argv = spec.get("argv")
    if not isinstance(raw_argv, list) or not raw_argv or len(raw_argv) > MAX_EXEC_ARGV:
        await send_frame(EXEC_ERROR, b"EXEC_START requires a non-empty argv list")
        return
    argv: list[str] = []
    for arg in raw_argv:
        if not isinstance(arg, str) or "\x00" in arg:
            await send_frame(EXEC_ERROR, b"EXEC_START argv items must be NUL-free strings")
            return
        argv.append(arg)

    raw_cwd = spec.get("cwd")
    if raw_cwd is not None and not isinstance(raw_cwd, str):
        await send_frame(EXEC_ERROR, b"EXEC_START cwd must be a string")
        return
    try:
        cwd = resolve_jailed_path(work_root, raw_cwd)
        if not cwd.is_dir():
            await send_frame(EXEC_ERROR, b"EXEC_START cwd is not a directory")
            return
    except (PermissionError, FileNotFoundError, RuntimeError) as exc:
        await send_frame(EXEC_ERROR, str(exc).encode("utf-8"))
        return

    raw_env = spec.get("env")
    user_env = raw_env if isinstance(raw_env, dict) else None
    env = build_exec_env(
        work_root,
        slot_id,
        user_env,
        home_dir=home_dir,
        tmp_dir=tmp_dir,
        extra_env=extra_env,
    )
    env["PWD"] = str(cwd)

    use_tty = bool(spec.get("tty", False))
    cols = int(spec.get("cols", 120)) if isinstance(spec.get("cols", 120), int) else 120
    rows = int(spec.get("rows", 36)) if isinstance(spec.get("rows", 36), int) else 36

    if use_tty:
        await _run_exec_pty(argv, cwd, env, cols, rows, recv_frame, send_frame)
    else:
        await _run_exec_pipe(argv, cwd, env, recv_frame, send_frame)


async def _run_exec_pipe(
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    recv_frame: Callable[[], Awaitable[tuple[int, bytes] | None]],
    send_frame: Callable[[int, bytes], Awaitable[None]],
) -> None:
    proc: asyncio.subprocess.Process | None = None
    proc_pid: int | None = None
    begin_child_spawn()
    try:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(cwd),
                env=env,
                start_new_session=True,
            )
            proc_pid = proc.pid
        except (OSError, ValueError, UnicodeEncodeError, subprocess.SubprocessError) as exc:
            await send_frame(EXEC_ERROR, f"exec failed: {exc}".encode("utf-8"))
            await send_frame(EXEC_EXIT, struct.pack("!i", 127))
            return
    finally:
        # R2-M4: Always pair begin_child_spawn/end_child_spawn even on UnicodeEncodeError or CancelledError.
        end_child_spawn(proc_pid)
    assert proc is not None

    disconnected = False

    async def _pump_stream(stream: asyncio.StreamReader | None, frame_type: int) -> None:
        if stream is None:
            return
        while True:
            chunk = await stream.read(16384)
            if not chunk:
                break
            await send_frame(frame_type, chunk)

    async def _pump_stdin() -> None:
        nonlocal disconnected
        stdin_closed = False
        try:
            while True:
                frame = await recv_frame()
                if frame is None:
                    # R1-M2: Client disconnected — terminate entire process group so exec never leaks.
                    disconnected = True
                    _kill_process_group(proc.pid, int(signal.SIGHUP))
                    await asyncio.sleep(0.15)
                    _kill_process_group(proc.pid, int(signal.SIGKILL))
                    break
                mtype, data = frame
                if mtype == EXEC_STDIN:
                    if not stdin_closed and proc.stdin is not None and not proc.stdin.is_closing() and data:
                        try:
                            proc.stdin.write(data)
                            await proc.stdin.drain()
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                            # R3-M2: Child closed stdin early (e.g. `head -1`, `grep -q`). Close pipe and keep
                            # discarding remaining EXEC_STDIN frames so child flushes output and returns EXEC_EXIT!
                            stdin_closed = True
                            try:
                                proc.stdin.close()
                            except Exception:  # noqa: BLE001
                                pass
                elif mtype == EXEC_STDIN_EOF:
                    stdin_closed = True
                    if proc.stdin is not None and not proc.stdin.is_closing():
                        try:
                            proc.stdin.write_eof()
                        except (OSError, RuntimeError):
                            pass
                        try:
                            proc.stdin.close()
                        except Exception:  # noqa: BLE001
                            pass
                elif mtype == EXEC_SIGNAL and len(data) == 1:
                    sig_num = ALLOWED_EXEC_SIGNALS.get(data[0])
                    if sig_num is not None and proc.returncode is None:
                        _kill_process_group(proc.pid, sig_num)
        finally:
            if proc.stdin is not None and not proc.stdin.is_closing():
                try:
                    proc.stdin.close()
                except Exception:  # noqa: BLE001
                    pass

    stdout_task = asyncio.create_task(_pump_stream(proc.stdout, EXEC_STDOUT))
    stderr_task = asyncio.create_task(_pump_stream(proc.stderr, EXEC_STDERR))
    stdin_task = asyncio.create_task(_pump_stdin())

    try:
        rc = await proc.wait()
        if not disconnected:
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            await send_frame(EXEC_EXIT, struct.pack("!i", int(rc)))
    finally:
        stdin_task.cancel()
        stdout_task.cancel()
        stderr_task.cancel()
        # R1-M2: Unconditionally kill the entire process group even if the leader already exited
        # (reaps stranded background grandchildren spawned inside the exec session).
        _kill_process_group(proc.pid, int(signal.SIGKILL))
        if proc.returncode is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
        if proc_pid is not None:
            unregister_tracked_child(proc_pid)
        await asyncio.gather(stdin_task, stdout_task, stderr_task, return_exceptions=True)


async def _run_exec_pty(
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    cols: int,
    rows: int,
    recv_frame: Callable[[], Awaitable[tuple[int, bytes] | None]],
    send_frame: Callable[[int, bytes], Awaitable[None]],
) -> None:
    master_fd, slave_fd = pty.openpty()
    proc: asyncio.subprocess.Process | None = None
    proc_pid: int | None = None
    begin_child_spawn()
    try:
        try:
            _set_pty_winsize(slave_fd, cols, rows)
            # R2-M5: Use asyncio.create_subprocess_exec so PTY exec never ties up a default-executor thread!
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(cwd),
                env=env,
                close_fds=True,
                preexec_fn=_make_ctty_preexec(slave_fd),
            )
            proc_pid = proc.pid
        except (OSError, ValueError, UnicodeEncodeError, subprocess.SubprocessError) as exc:
            os.close(master_fd)
            os.close(slave_fd)
            await send_frame(EXEC_ERROR, f"pty exec failed: {exc}".encode("utf-8"))
            await send_frame(EXEC_EXIT, struct.pack("!i", 127))
            return
        except BaseException:
            os.close(master_fd)
            os.close(slave_fd)
            raise
    finally:
        # R2-M4: Always clear _SPAWN_IN_PROGRESS on every exit path.
        end_child_spawn(proc_pid)
    assert proc is not None
    os.close(slave_fd)

    loop = asyncio.get_running_loop()
    out_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)
    os.set_blocking(master_fd, False)
    disconnected = False
    reader_paused = False
    reader_eof = False
    master_closed = False

    def _on_readable() -> None:
        nonlocal reader_paused, reader_eof
        if master_closed or reader_eof:
            return
        # R2-M6: Pause PTY reads via loop.remove_reader before reading when out_queue is full (zero dropped output!).
        if out_queue.full():
            try:
                loop.remove_reader(master_fd)
            except Exception:  # noqa: BLE001
                pass
            reader_paused = True
            return
        try:
            chunk = os.read(master_fd, 16384)
        except BlockingIOError:
            return
        except OSError:
            chunk = b""
        if not chunk:
            reader_eof = True
            try:
                loop.remove_reader(master_fd)
            except Exception:  # noqa: BLE001
                pass
            try:
                out_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass
            return
        out_queue.put_nowait(chunk)

    loop.add_reader(master_fd, _on_readable)

    async def _pump_pty_out() -> None:
        nonlocal reader_paused
        while True:
            chunk = await out_queue.get()
            if reader_paused and not reader_eof and not master_closed:
                reader_paused = False
                try:
                    loop.add_reader(master_fd, _on_readable)
                except Exception:  # noqa: BLE001
                    pass
            if chunk is None:
                break
            await send_frame(EXEC_STDOUT, chunk)

    async def _pump_pty_in() -> None:
        nonlocal disconnected
        pty_in_closed = False
        while True:
            frame = await recv_frame()
            if frame is None:
                # R1-M2: Client disconnected — kill process group cleanly.
                disconnected = True
                _kill_process_group(proc.pid, int(signal.SIGHUP))
                await asyncio.sleep(0.15)
                _kill_process_group(proc.pid, int(signal.SIGKILL))
                break
            mtype, data = frame
            if mtype == EXEC_STDIN and data and not pty_in_closed:
                view = memoryview(data)
                offset = 0
                while offset < len(view):
                    try:
                        n = os.write(master_fd, view[offset:])
                        if n <= 0:
                            break
                        offset += n
                    except BlockingIOError:
                        await asyncio.sleep(0.002)
                    except OSError:
                        # R3-M2: Slave PTY closed early; discard remaining stdin without killing child.
                        pty_in_closed = True
                        break
            elif mtype == EXEC_RESIZE and len(data) == 4:
                new_cols, new_rows = struct.unpack("!HH", data)
                try:
                    _set_pty_winsize(master_fd, new_cols, new_rows)
                    if proc.returncode is None:
                        _kill_process_group(proc.pid, int(signal.SIGWINCH))
                except OSError:
                    pass
            elif mtype == EXEC_SIGNAL and len(data) == 1:
                sig_num = ALLOWED_EXEC_SIGNALS.get(data[0])
                if sig_num is not None and proc.returncode is None:
                    _kill_process_group(proc.pid, sig_num)

    out_task = asyncio.create_task(_pump_pty_out())
    in_task = asyncio.create_task(_pump_pty_in())
    try:
        rc = await proc.wait()
        if not disconnected:
            try:
                await asyncio.wait_for(out_task, timeout=5.0)
            except asyncio.TimeoutError:
                pass
            await send_frame(EXEC_EXIT, struct.pack("!i", int(rc)))
    finally:
        in_task.cancel()
        out_task.cancel()
        master_closed = True
        try:
            loop.remove_reader(master_fd)
        except Exception:  # noqa: BLE001
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        # R1-M2: Unconditionally terminate entire process group so background children never leak.
        _kill_process_group(proc.pid, int(signal.SIGKILL))
        if proc.returncode is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
        if proc_pid is not None:
            unregister_tracked_child(proc_pid)
        await asyncio.gather(in_task, out_task, return_exceptions=True)


# ---------------------------------------------------------------------------
# Pure-Python Non-Root `9p2000.L` Server & Client (Jailed Strictly to `/work`)
# ---------------------------------------------------------------------------

P9_VERSION = "9P2000.L"
P9_MIN_MSIZE = 4096
P9_DEFAULT_MSIZE = 65536
# R1-H2: Strictly <= ws_protocol.MAX_FRAME_BYTES (1 MiB) - 5-byte Wisp header with headroom.
P9_MAX_MSIZE = 512 * 1024
MAX_P9_WALK_COMPONENTS = 16
P9_NOTAG = 0xFFFF
P9_NOFID = 0xFFFFFFFF
P9_V9FS_MAGIC = 0x01021997

# 9P2000.L message type codes (matching Linux include/net/9p/9p.h)
P9_RLERROR = 7
P9_TSTATFS = 8
P9_RSTATFS = 9
P9_TLOPEN = 12
P9_RLOPEN = 13
P9_TLCREATE = 14
P9_RLCREATE = 15
P9_TSYMLINK = 16
P9_RSYMLINK = 17
P9_TMKNOD = 18
P9_RMKNOD = 19
P9_TRENAME = 20
P9_RRENAME = 21
P9_TREADLINK = 22
P9_RREADLINK = 23
P9_TGETATTR = 24
P9_RGETATTR = 25
P9_TSETATTR = 26
P9_RSETATTR = 27
P9_TREADDIR = 40
P9_RREADDIR = 41
P9_TFSYNC = 50
P9_RFSYNC = 51
P9_TMKDIR = 72
P9_RMKDIR = 73
P9_TRENAMEAT = 74
P9_RRENAMEAT = 75
P9_TUNLINKAT = 76
P9_RUNLINKAT = 77
P9_TVERSION = 100
P9_RVERSION = 101
P9_TATTACH = 104
P9_RATTACH = 105
P9_TFLUSH = 108
P9_RFLUSH = 109
P9_TWALK = 110
P9_RWALK = 111
P9_TREAD = 116
P9_RREAD = 117
P9_TWRITE = 118
P9_RWRITE = 119
P9_TCLUNK = 120
P9_RCLUNK = 121
P9_TREMOVE = 122
P9_RREMOVE = 123

# QID type bits
P9_QTDIR = 0x80
P9_QTSYMLINK = 0x02
P9_QTFILE = 0x00

# 9P2000.L open flags (Linux x86/arm64 canonical values)
P9_DOTL_RDONLY = 0o00000000
P9_DOTL_WRONLY = 0o00000001
P9_DOTL_RDWR = 0o00000002
P9_DOTL_CREATE = 0o00000100
P9_DOTL_EXCL = 0o00000200
P9_DOTL_TRUNC = 0o00001000
P9_DOTL_APPEND = 0o00002000
P9_DOTL_DIRECTORY = 0o00200000

# 9P2000.L getattr / setattr masks
P9_GETATTR_BASIC = 0x000007FF
P9_SETATTR_MODE = 0x00000001
P9_SETATTR_UID = 0x00000002
P9_SETATTR_GID = 0x00000004
P9_SETATTR_SIZE = 0x00000008
P9_SETATTR_ATIME = 0x00000010
P9_SETATTR_MTIME = 0x00000020
P9_SETATTR_ATIME_SET = 0x00000080
P9_SETATTR_MTIME_SET = 0x00000100

P9_AT_REMOVEDIR = 0x200

# Linux canonical errno values for Rlerror (portable across macOS/Linux hosts)
LINUX_EPERM = 1
LINUX_ENOENT = 2
LINUX_EIO = 5
LINUX_EBADF = 9
LINUX_EACCES = 13
LINUX_EEXIST = 17
LINUX_ENOTDIR = 20
LINUX_EISDIR = 21
LINUX_EINVAL = 22
LINUX_ENOTEMPTY = 39
LINUX_ELOOP = 40
LINUX_EOPNOTSUPP = 95

_HOST_ERRNO_TO_LINUX: dict[int, int] = {
    errno.EPERM: LINUX_EPERM,
    errno.ENOENT: LINUX_ENOENT,
    errno.EIO: LINUX_EIO,
    errno.EBADF: LINUX_EBADF,
    errno.EACCES: LINUX_EACCES,
    errno.EEXIST: LINUX_EEXIST,
    errno.ENOTDIR: LINUX_ENOTDIR,
    errno.EISDIR: LINUX_EISDIR,
    errno.EINVAL: LINUX_EINVAL,
    errno.ENOTEMPTY: LINUX_ENOTEMPTY,
    errno.ELOOP: LINUX_ELOOP,
    errno.EOPNOTSUPP: LINUX_EOPNOTSUPP,
}


def _pack_p9_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("<H", len(raw)) + raw


def _unpack_p9_str(buf: bytes, offset: int) -> tuple[str, int]:
    if offset + 2 > len(buf):
        raise ValueError("truncated 9p string length")
    (slen,) = struct.unpack_from("<H", buf, offset)
    offset += 2
    if offset + slen > len(buf):
        raise ValueError("truncated 9p string body")
    val = buf[offset : offset + slen].decode("utf-8", errors="strict")
    return val, offset + slen


def _pack_p9_msg(msg_type: int, tag: int, body: bytes) -> bytes:
    size = 7 + len(body)
    return struct.pack("<IBH", size, msg_type & 0xFF, tag & 0xFFFF) + body


def _pack_qid(st: os.stat_result) -> bytes:
    if stat.S_ISDIR(st.st_mode):
        qtype = P9_QTDIR
    elif stat.S_ISLNK(st.st_mode):
        qtype = P9_QTSYMLINK
    else:
        qtype = P9_QTFILE
    version = int(st.st_mtime) & 0xFFFFFFFF
    qid_path = int(st.st_ino) & 0xFFFFFFFFFFFFFFFF
    return struct.pack("<BIQ", qtype, version, qid_path)


def _dirent_dtype(mode: int) -> int:
    if stat.S_ISDIR(mode):
        return 4  # DT_DIR
    if stat.S_ISREG(mode):
        return 8  # DT_REG
    if stat.S_ISLNK(mode):
        return 10  # DT_LNK
    return 0  # DT_UNKNOWN


def _os_errno_to_linux(exc: OSError) -> int:
    if exc.errno is not None and exc.errno in _HOST_ERRNO_TO_LINUX:
        return _HOST_ERRNO_TO_LINUX[exc.errno]
    return LINUX_EIO


class NinePFrameDecoder:
    """Incremental streaming decoder for 9P2000.L packets (`[size:u32 LE][type:u8][tag:u16 LE]...`)."""

    def __init__(self, max_msize: int = P9_MAX_MSIZE) -> None:
        self._buf = bytearray()
        self._max_msize = max_msize

    def feed(self, data: bytes) -> list[bytes]:
        if data:
            self._buf.extend(data)
        packets: list[bytes] = []
        while len(self._buf) >= 4:
            (size,) = struct.unpack_from("<I", self._buf, 0)
            if size < 7 or size > self._max_msize:
                raise ValueError(f"invalid 9p2000.L packet size: {size}")
            if len(self._buf) < size:
                break
            packets.append(bytes(self._buf[:size]))
            del self._buf[:size]
        return packets


@dataclass
class _NinePFid:
    path: Path
    fd: int | None = None
    is_dir: bool = False
    open_flags: int = 0
    uid: int = 65532
    gid: int = 65532


class NineP2000LServer:
    """Pure-Python non-root `9p2000.L` filesystem server strictly jailed to `work_root`.

    Enforces:
      - Zero `chown` / `setuid` / `setgid` / device nodes (`Tmknod` refused with `EPERM`).
      - Zero `..` escapes above `work_root` and zero `..` inside `Tsymlink` targets.
      - Re-resolves `os.path.realpath()` on parent AND target in EVERY operation so
        `Tsymlink` + `Trenameat` / stale directory fids can never escape `work_root` (R1-M1).
      - `O_NOFOLLOW` on opens and FD-based `fchmod`/`ftruncate` on `Tsetattr`.
    """

    def __init__(self, work_root: Path, *, uid: int = 65532, gid: int = 65532) -> None:
        self.work_root = Path(os.path.realpath(work_root))
        self.work_root.mkdir(parents=True, exist_ok=True)
        self.uid = uid
        self.gid = gid
        self.msize = P9_DEFAULT_MSIZE
        self._fids: dict[int, _NinePFid] = {}
        self._max_fids = 2048

    def close(self) -> None:
        for state in self._fids.values():
            if state.fd is not None:
                try:
                    os.close(state.fd)
                except OSError:
                    pass
                state.fd = None
        self._fids.clear()

    def _validate_component(self, name: str) -> None:
        if not name or "/" in name or "\x00" in name:
            raise PermissionError("invalid path component")

    def _reject_special_mode(self, mode: int) -> None:
        if stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
            raise PermissionError("special device/FIFO/socket nodes are forbidden")

    def _verify_real_parent_dir(self, state: _NinePFid) -> Path:
        """Re-verifies that `state.path` is a real non-symlink directory strictly inside `work_root`."""
        parent_lex = state.path
        if not _is_within_root(parent_lex, self.work_root):
            raise PermissionError("parent directory escapes jailed /work root")
        st_l = os.lstat(parent_lex)
        if stat.S_ISLNK(st_l.st_mode):
            raise PermissionError("directory fid unexpectedly resolved to a symlink")
        if not stat.S_ISDIR(st_l.st_mode):
            raise NotADirectoryError("fid is not a directory")
        real_parent = _realpath_strict(parent_lex)
        if not _is_within_root(real_parent, self.work_root):
            raise PermissionError("canonical parent directory escapes jailed /work root")
        st_r = os.lstat(real_parent)
        if not stat.S_ISDIR(st_r.st_mode):
            raise NotADirectoryError("canonical parent is not a directory")
        return real_parent

    def _verify_real_path(self, candidate: Path, *, allow_symlink_self: bool = False) -> tuple[Path, os.stat_result]:
        """Re-resolves `candidate`'s parent and canonical target strictly inside `work_root`."""
        if not _is_within_root(candidate, self.work_root):
            raise PermissionError("path escapes jailed /work root")
        if candidate != self.work_root:
            parent_real = _realpath_strict(candidate.parent)
            if not _is_within_root(parent_real, self.work_root):
                raise PermissionError("parent path escapes jailed /work root")
            checked = parent_real / candidate.name
        else:
            checked = self.work_root

        st_l = os.lstat(checked)
        if stat.S_ISLNK(st_l.st_mode):
            target_real = _realpath_strict(checked)
            if not _is_within_root(target_real, self.work_root):
                raise PermissionError("symlink target escapes jailed /work root")
            if allow_symlink_self:
                return checked, st_l
            st_t = os.lstat(target_real)
            if stat.S_ISLNK(st_t.st_mode):
                raise PermissionError("unresolved symlink chain refused")
            self._reject_special_mode(st_t.st_mode)
            return target_real, st_t

        real_path = _realpath_strict(checked)
        if not _is_within_root(real_path, self.work_root):
            raise PermissionError("canonical path escapes jailed /work root")
        self._reject_special_mode(st_l.st_mode)
        return real_path, st_l

    def _step_component(self, cur: Path, comp: str) -> tuple[Path, os.stat_result]:
        self._validate_component(comp)
        cur_real, cur_st = self._verify_real_path(cur, allow_symlink_self=False)
        if comp == ".":
            return cur_real, cur_st
        if comp == "..":
            if cur_real == self.work_root:
                raise PermissionError("directory traversal above /work refused")
            nxt = cur_real.parent
            if not _is_within_root(nxt, self.work_root):
                raise PermissionError("directory traversal above /work refused")
            return self._verify_real_path(nxt, allow_symlink_self=False)

        if not stat.S_ISDIR(cur_st.st_mode):
            raise NotADirectoryError("cannot walk through non-directory")
        nxt = cur_real / comp
        return self._verify_real_path(nxt, allow_symlink_self=True)

    def _error(self, tag: int, linux_errno: int) -> bytes:
        return _pack_p9_msg(P9_RLERROR, tag, struct.pack("<I", linux_errno))

    def _require_fid(self, fid: int) -> _NinePFid:
        state = self._fids.get(fid)
        if state is None:
            raise KeyError(fid)
        return state

    def _clunk_fid(self, fid: int) -> None:
        state = self._fids.pop(fid, None)
        if state is not None and state.fd is not None:
            try:
                os.close(state.fd)
            except OSError:
                pass
            state.fd = None

    def handle_packet(self, packet: bytes) -> bytes:
        """Handles one complete 9P2000.L request packet and returns the wire response packet."""
        if len(packet) < 7:
            return self._error(P9_NOTAG, LINUX_EINVAL)
        size, msg_type, tag = struct.unpack_from("<IBH", packet, 0)
        if size != len(packet):
            return self._error(tag, LINUX_EINVAL)
        body = packet[7:]
        try:
            if msg_type == P9_TVERSION:
                return self._handle_version(tag, body)
            if msg_type == P9_TATTACH:
                return self._handle_attach(tag, body)
            if msg_type == P9_TFLUSH:
                return _pack_p9_msg(P9_RFLUSH, tag, b"")
            if msg_type == P9_TWALK:
                return self._handle_walk(tag, body)
            if msg_type == P9_TGETATTR:
                return self._handle_getattr(tag, body)
            if msg_type == P9_TSETATTR:
                return self._handle_setattr(tag, body)
            if msg_type == P9_TLOPEN:
                return self._handle_lopen(tag, body)
            if msg_type == P9_TLCREATE:
                return self._handle_lcreate(tag, body)
            if msg_type == P9_TREAD:
                return self._handle_read(tag, body)
            if msg_type == P9_TWRITE:
                return self._handle_write(tag, body)
            if msg_type == P9_TREADDIR:
                return self._handle_readdir(tag, body)
            if msg_type == P9_TMKDIR:
                return self._handle_mkdir(tag, body)
            if msg_type == P9_TSYMLINK:
                return self._handle_symlink(tag, body)
            if msg_type == P9_TREADLINK:
                return self._handle_readlink(tag, body)
            if msg_type == P9_TMKNOD:
                return self._error(tag, LINUX_EPERM)
            if msg_type == P9_TRENAME:
                return self._handle_rename(tag, body)
            if msg_type == P9_TRENAMEAT:
                return self._handle_renameat(tag, body)
            if msg_type == P9_TUNLINKAT:
                return self._handle_unlinkat(tag, body)
            if msg_type == P9_TREMOVE:
                return self._handle_remove(tag, body)
            if msg_type == P9_TFSYNC:
                return self._handle_fsync(tag, body)
            if msg_type == P9_TSTATFS:
                return self._handle_statfs(tag, body)
            if msg_type == P9_TCLUNK:
                (fid,) = struct.unpack_from("<I", body, 0)
                self._clunk_fid(fid)
                return _pack_p9_msg(P9_RCLUNK, tag, b"")
            return self._error(tag, LINUX_EOPNOTSUPP)
        except KeyError:
            return self._error(tag, LINUX_EBADF)
        except PermissionError:
            return self._error(tag, LINUX_EPERM)
        except FileNotFoundError:
            return self._error(tag, LINUX_ENOENT)
        except FileExistsError:
            return self._error(tag, LINUX_EEXIST)
        except NotADirectoryError:
            return self._error(tag, LINUX_ENOTDIR)
        except IsADirectoryError:
            return self._error(tag, LINUX_EISDIR)
        except RuntimeError:
            return self._error(tag, LINUX_ELOOP)
        except OSError as exc:
            return self._error(tag, _os_errno_to_linux(exc))
        except (ValueError, OverflowError, struct.error):
            return self._error(tag, LINUX_EINVAL)

    def _handle_version(self, tag: int, body: bytes) -> bytes:
        (req_msize,) = struct.unpack_from("<I", body, 0)
        version_str, _ = _unpack_p9_str(body, 4)
        self.close()
        negotiated = max(P9_MIN_MSIZE, min(req_msize, P9_MAX_MSIZE))
        self.msize = negotiated
        resp_ver = P9_VERSION if version_str == P9_VERSION else "unknown"
        return _pack_p9_msg(P9_RVERSION, tag, struct.pack("<I", negotiated) + _pack_p9_str(resp_ver))

    def _handle_attach(self, tag: int, body: bytes) -> bytes:
        fid, _afid = struct.unpack_from("<II", body, 0)
        if fid == P9_NOFID or len(self._fids) >= self._max_fids:
            return self._error(tag, LINUX_EINVAL)
        # Parse optional 9P2000.L `uname="<uid>:<gid>"` or `n_uname` so a non-root browser VM user
        # (e.g. Alpine uid=1000 mounting with `access=any,uname=1000:1000`) gets matching non-root
        # VFS metadata per fid without ever running as root or projecting UID/GID 0.
        # Default / NOUID / root attach keeps 65532:65532.
        proj_uid = self.uid
        proj_gid = self.gid
        try:
            uname, off = _unpack_p9_str(body, 8)
            _aname, off = _unpack_p9_str(body, off)
            n_uname = 0xFFFFFFFF
            if off + 4 <= len(body):
                (n_uname,) = struct.unpack_from("<I", body, off)
            if ":" in uname:
                u_part, g_part = uname.split(":", 1)
                if u_part.isascii() and u_part.isdigit() and g_part.isascii() and g_part.isdigit():
                    u_val, g_val = int(u_part), int(g_part)
                    if 1 <= u_val < 0xFFFFFFFE and 1 <= g_val < 0xFFFFFFFE:
                        proj_uid = u_val
                        proj_gid = g_val
            elif 1 <= n_uname < 0xFFFFFFFE:
                proj_uid = n_uname
                proj_gid = n_uname
        except ValueError:
            pass
        self._clunk_fid(fid)
        st = os.lstat(self.work_root)
        self._fids[fid] = _NinePFid(path=self.work_root, is_dir=True, uid=proj_uid, gid=proj_gid)
        return _pack_p9_msg(P9_RATTACH, tag, _pack_qid(st))

    def _handle_walk(self, tag: int, body: bytes) -> bytes:
        fid, newfid, nwname = struct.unpack_from("<IIH", body, 0)
        if nwname > MAX_P9_WALK_COMPONENTS:
            return self._error(tag, LINUX_EINVAL)
        offset = 10
        names: list[str] = []
        for _ in range(nwname):
            comp, offset = _unpack_p9_str(body, offset)
            names.append(comp)
        base = self._require_fid(fid)
        if newfid == P9_NOFID:
            return self._error(tag, LINUX_EINVAL)
        if newfid != fid and len(self._fids) >= self._max_fids:
            return self._error(tag, LINUX_EINVAL)

        cur, _ = self._verify_real_path(base.path, allow_symlink_self=True)
        qids: list[bytes] = []
        for idx, comp in enumerate(names):
            try:
                cur, st = self._step_component(cur, comp)
                qids.append(_pack_qid(st))
            except PermissionError:
                return self._error(tag, LINUX_EPERM)
            except FileNotFoundError:
                if idx == 0:
                    return self._error(tag, LINUX_ENOENT)
                break

        if len(qids) == len(names):
            final_path, st_final = self._verify_real_path(cur, allow_symlink_self=True)
            uid, gid = base.uid, base.gid
            # R2-L1: Always clunk newfid (including in-place newfid == fid) so any open FD is never leaked.
            self._clunk_fid(newfid)
            self._fids[newfid] = _NinePFid(
                path=final_path,
                is_dir=stat.S_ISDIR(st_final.st_mode),
                uid=uid,
                gid=gid,
            )
        return _pack_p9_msg(P9_RWALK, tag, struct.pack("<H", len(qids)) + b"".join(qids))

    def _handle_getattr(self, tag: int, body: bytes) -> bytes:
        fid, req_mask = struct.unpack_from("<IQ", body, 0)
        state = self._require_fid(fid)
        _path, st = self._verify_real_path(state.path, allow_symlink_self=True)
        valid = req_mask & P9_GETATTR_BASIC
        blksize = getattr(st, "st_blksize", 4096) or 4096
        blocks = getattr(st, "st_blocks", (st.st_size + 511) // 512)
        atime_sec = int(st.st_atime_ns // 1_000_000_000)
        atime_nsec = int(st.st_atime_ns % 1_000_000_000)
        mtime_sec = int(st.st_mtime_ns // 1_000_000_000)
        mtime_nsec = int(st.st_mtime_ns % 1_000_000_000)
        ctime_sec = int(st.st_ctime_ns // 1_000_000_000)
        ctime_nsec = int(st.st_ctime_ns % 1_000_000_000)
        resp = (
            struct.pack("<Q", valid)
            + _pack_qid(st)
            + struct.pack(
                "<IIIQQQQQQQQQQQQQQ",
                st.st_mode & 0xFFFFFFFF,
                state.uid,
                state.gid,
                st.st_nlink,
                0,
                st.st_size,
                blksize,
                blocks,
                atime_sec,
                atime_nsec,
                mtime_sec,
                mtime_nsec,
                ctime_sec,
                ctime_nsec,
                0,
                0,
                0,
            )
            + struct.pack("<Q", 0)
        )
        return _pack_p9_msg(P9_RGETATTR, tag, resp)

    def _handle_setattr(self, tag: int, body: bytes) -> bytes:
        fid, valid, mode, _uid, _gid, size, atime_sec, atime_nsec, mtime_sec, mtime_nsec = struct.unpack_from(
            "<IIIIIQQQQQ", body, 0
        )
        state = self._require_fid(fid)
        if valid & (P9_SETATTR_UID | P9_SETATTR_GID):
            return self._error(tag, LINUX_EPERM)
        # R1-M1: Re-verify real path and never follow symlinks on setattr (use O_NOFOLLOW FD).
        real_path, st_l = self._verify_real_path(state.path, allow_symlink_self=True)
        if stat.S_ISLNK(st_l.st_mode):
            return self._error(tag, LINUX_EPERM)

        if stat.S_ISDIR(st_l.st_mode):
            if valid & P9_SETATTR_SIZE:
                return self._error(tag, LINUX_EISDIR)
            if valid & P9_SETATTR_MODE:
                os.chmod(real_path, mode & 0o777)
            if valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME):
                st = os.lstat(real_path)
                now_ns = time.time_ns()
                a_ns = (
                    (atime_sec * 1_000_000_000 + atime_nsec)
                    if (valid & P9_SETATTR_ATIME_SET)
                    else (now_ns if (valid & P9_SETATTR_ATIME) else st.st_atime_ns)
                )
                m_ns = (
                    (mtime_sec * 1_000_000_000 + mtime_nsec)
                    if (valid & P9_SETATTR_MTIME_SET)
                    else (now_ns if (valid & P9_SETATTR_MTIME) else st.st_mtime_ns)
                )
                os.utime(real_path, ns=(a_ns, m_ns))
            return _pack_p9_msg(P9_RSETATTR, tag, b"")

        # Regular file: operate on an O_NOFOLLOW FD (`fchmod`/`ftruncate`/`utime(fd)`).
        open_mode = os.O_RDWR if (valid & P9_SETATTR_SIZE) else os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            open_mode |= os.O_NOFOLLOW
        temp_fd = os.open(real_path, open_mode)
        try:
            st_fd = os.fstat(temp_fd)
            self._reject_special_mode(st_fd.st_mode)
            if valid & P9_SETATTR_MODE:
                os.fchmod(temp_fd, mode & 0o777)
            if valid & P9_SETATTR_SIZE:
                os.ftruncate(temp_fd, size)
            if valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME):
                now_ns = time.time_ns()
                a_ns = (
                    (atime_sec * 1_000_000_000 + atime_nsec)
                    if (valid & P9_SETATTR_ATIME_SET)
                    else (now_ns if (valid & P9_SETATTR_ATIME) else st_fd.st_atime_ns)
                )
                m_ns = (
                    (mtime_sec * 1_000_000_000 + mtime_nsec)
                    if (valid & P9_SETATTR_MTIME_SET)
                    else (now_ns if (valid & P9_SETATTR_MTIME) else st_fd.st_mtime_ns)
                )
                os.utime(temp_fd, ns=(a_ns, m_ns))
        finally:
            os.close(temp_fd)
        return _pack_p9_msg(P9_RSETATTR, tag, b"")

    def _translate_open_flags(self, p9_flags: int) -> int:
        acc = p9_flags & 0x3
        os_flags = os.O_RDONLY
        if acc == P9_DOTL_WRONLY:
            os_flags = os.O_WRONLY
        elif acc == P9_DOTL_RDWR:
            os_flags = os.O_RDWR
        if p9_flags & P9_DOTL_TRUNC:
            os_flags |= os.O_TRUNC
        if p9_flags & P9_DOTL_APPEND:
            os_flags |= os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            os_flags |= os.O_NOFOLLOW
        return os_flags

    def _handle_lopen(self, tag: int, body: bytes) -> bytes:
        fid, p9_flags = struct.unpack_from("<II", body, 0)
        state = self._require_fid(fid)
        target_path, st = self._verify_real_path(state.path, allow_symlink_self=False)

        if state.fd is not None:
            os.close(state.fd)
            state.fd = None

        if stat.S_ISDIR(st.st_mode):
            state.path = target_path
            state.is_dir = True
            state.open_flags = p9_flags
        else:
            if p9_flags & P9_DOTL_DIRECTORY:
                return self._error(tag, LINUX_ENOTDIR)
            os_flags = self._translate_open_flags(p9_flags)
            # L-d: Open with O_NONBLOCK so a racing FIFO/device can never block before fstat verification.
            if hasattr(os, "O_NONBLOCK"):
                os_flags |= os.O_NONBLOCK
            fd = os.open(target_path, os_flags)
            try:
                st_fd = os.fstat(fd)
                self._reject_special_mode(st_fd.st_mode)
                os.set_blocking(fd, True)
            except BaseException:
                os.close(fd)
                raise
            state.path = target_path
            state.fd = fd
            state.is_dir = False
            state.open_flags = p9_flags
            st = st_fd

        iounit = max(4096, self.msize - 24)
        return _pack_p9_msg(P9_RLOPEN, tag, _pack_qid(st) + struct.pack("<I", iounit))

    def _handle_lcreate(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        name, offset = _unpack_p9_str(body, 4)
        p9_flags, mode, _gid = struct.unpack_from("<III", body, offset)
        state = self._require_fid(fid)
        if not state.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        # R1-M1: Always re-verify parent fid is a real non-symlink directory strictly inside work_root.
        parent_real = self._verify_real_parent_dir(state)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = parent_real / name
        if not _is_within_root(target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        # L3: Inspect pre-existing target before os.open so a FIFO/device/symlink can never hang or bypass jail.
        try:
            st_existing = os.lstat(target)
        except FileNotFoundError:
            st_existing = None
        if st_existing is not None:
            if stat.S_ISLNK(st_existing.st_mode):
                return self._error(tag, LINUX_EEXIST)
            self._reject_special_mode(st_existing.st_mode)
            if stat.S_ISDIR(st_existing.st_mode):
                return self._error(tag, LINUX_EISDIR)
        os_flags = self._translate_open_flags(p9_flags) | os.O_CREAT
        if hasattr(os, "O_NONBLOCK"):
            os_flags |= os.O_NONBLOCK
        if p9_flags & P9_DOTL_EXCL:
            os_flags |= os.O_EXCL
        safe_mode = (mode & 0o777) or 0o644
        fd = os.open(target, os_flags, safe_mode)
        try:
            st = os.fstat(fd)
            # L-d: Verify opened FD is not a special file (closes TOCTOU window after lstat) and clear O_NONBLOCK.
            self._reject_special_mode(st.st_mode)
            os.set_blocking(fd, True)
            target_real = _realpath_strict(target)
        except BaseException:
            os.close(fd)
            raise
        if not _is_within_root(target_real, self.work_root):
            os.close(fd)
            return self._error(tag, LINUX_EPERM)
        if state.fd is not None:
            try:
                os.close(state.fd)
            except OSError:
                pass
        state.path = target_real
        state.fd = fd
        state.is_dir = False
        state.open_flags = p9_flags
        iounit = max(4096, self.msize - 24)
        return _pack_p9_msg(P9_RLCREATE, tag, _pack_qid(st) + struct.pack("<I", iounit))

    def _handle_read(self, tag: int, body: bytes) -> bytes:
        fid, offset, count = struct.unpack_from("<IQI", body, 0)
        if offset >= (1 << 63):
            return self._error(tag, LINUX_EINVAL)
        state = self._require_fid(fid)
        if state.is_dir:
            return self._error(tag, LINUX_EISDIR)
        if state.fd is None:
            return self._error(tag, LINUX_EBADF)
        max_read = max(0, min(count, self.msize - 11))
        data = os.pread(state.fd, max_read, offset)
        return _pack_p9_msg(P9_RREAD, tag, struct.pack("<I", len(data)) + data)

    def _handle_write(self, tag: int, body: bytes) -> bytes:
        fid, offset, count = struct.unpack_from("<IQI", body, 0)
        if offset >= (1 << 63) or len(body) < 16 + count:
            return self._error(tag, LINUX_EINVAL)
        data = body[16 : 16 + count]
        state = self._require_fid(fid)
        if state.is_dir:
            return self._error(tag, LINUX_EISDIR)
        if state.fd is None:
            return self._error(tag, LINUX_EBADF)
        written = os.pwrite(state.fd, data, offset)
        return _pack_p9_msg(P9_RWRITE, tag, struct.pack("<I", written))

    def _handle_readdir(self, tag: int, body: bytes) -> bytes:
        fid, offset, count = struct.unpack_from("<IQI", body, 0)
        state = self._require_fid(fid)
        if not state.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        dir_real = self._verify_real_parent_dir(state)
        max_bytes = max(0, min(count, self.msize - 11))

        entries: list[tuple[str, os.stat_result]] = []
        entries.append((".", os.lstat(dir_real)))
        parent = dir_real.parent if dir_real != self.work_root else self.work_root
        entries.append(("..", os.lstat(parent)))
        for name in sorted(os.listdir(dir_real)):
            child = dir_real / name
            try:
                st = os.lstat(child)
                if stat.S_ISLNK(st.st_mode):
                    if not _is_within_root(_realpath_strict(child), self.work_root):
                        continue
                entries.append((name, st))
            except (OSError, PermissionError, RuntimeError):
                continue

        out = bytearray()
        for idx, (name, st) in enumerate(entries, start=1):
            if idx <= offset:
                continue
            entry_bytes = (
                _pack_qid(st)
                + struct.pack("<QB", idx, _dirent_dtype(st.st_mode))
                + _pack_p9_str(name)
            )
            if len(out) + len(entry_bytes) > max_bytes:
                break
            out.extend(entry_bytes)
        return _pack_p9_msg(P9_RREADDIR, tag, struct.pack("<I", len(out)) + bytes(out))

    def _handle_mkdir(self, tag: int, body: bytes) -> bytes:
        (dfid,) = struct.unpack_from("<I", body, 0)
        name, offset = _unpack_p9_str(body, 4)
        mode, _gid = struct.unpack_from("<II", body, offset)
        parent = self._require_fid(dfid)
        if not parent.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        parent_real = self._verify_real_parent_dir(parent)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = parent_real / name
        if not _is_within_root(target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        os.mkdir(target, (mode & 0o777) or 0o755)
        st = os.lstat(target)
        return _pack_p9_msg(P9_RMKDIR, tag, _pack_qid(st))

    def _handle_symlink(self, tag: int, body: bytes) -> bytes:
        (dfid,) = struct.unpack_from("<I", body, 0)
        name, offset = _unpack_p9_str(body, 4)
        symtgt, _offset2 = _unpack_p9_str(body, offset)
        parent = self._require_fid(dfid)
        if not parent.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        parent_real = self._verify_real_parent_dir(parent)
        self._validate_component(name)
        if name in (".", "..") or not symtgt or "\x00" in symtgt:
            return self._error(tag, LINUX_EINVAL)
        # R1-M1: Refuse absolute targets AND any `..` segment so Trenameat cannot weaponize
        # an intra-jail relative symlink into an outside-jail symlink!
        if symtgt.startswith("/") or ".." in symtgt.split("/"):
            return self._error(tag, LINUX_EPERM)
        candidate_target = _realpath_strict(parent_real / symtgt)
        if not _is_within_root(candidate_target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        link_path = parent_real / name
        if not _is_within_root(link_path, self.work_root):
            return self._error(tag, LINUX_EPERM)
        os.symlink(symtgt, link_path)
        st = os.lstat(link_path)
        return _pack_p9_msg(P9_RSYMLINK, tag, _pack_qid(st))

    def _handle_readlink(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        state = self._require_fid(fid)
        checked, st = self._verify_real_path(state.path, allow_symlink_self=True)
        if not stat.S_ISLNK(st.st_mode):
            return self._error(tag, LINUX_EINVAL)
        target = os.readlink(checked)
        if not _is_within_root(_realpath_strict(checked), self.work_root):
            return self._error(tag, LINUX_EPERM)
        return _pack_p9_msg(P9_RREADLINK, tag, _pack_p9_str(target))

    def _handle_rename(self, tag: int, body: bytes) -> bytes:
        fid, dfid = struct.unpack_from("<II", body, 0)
        name, _ = _unpack_p9_str(body, 8)
        src = self._require_fid(fid)
        dst_dir = self._require_fid(dfid)
        if not dst_dir.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        src_path, src_st = self._verify_real_path(src.path, allow_symlink_self=True)
        if src_path == self.work_root:
            return self._error(tag, LINUX_EPERM)
        dst_dir_real = self._verify_real_parent_dir(dst_dir)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        dst = dst_dir_real / name
        if not _is_within_root(dst, self.work_root):
            return self._error(tag, LINUX_EPERM)
        # R1-M1: If renaming a symlink, verify its target remains inside work_root at the new parent!
        if stat.S_ISLNK(src_st.st_mode):
            raw_tgt = os.readlink(src_path)
            if raw_tgt.startswith("/") or ".." in raw_tgt.split("/"):
                return self._error(tag, LINUX_EPERM)
            if not _is_within_root(_realpath_strict(dst_dir_real / raw_tgt), self.work_root):
                return self._error(tag, LINUX_EPERM)
        os.rename(src_path, dst)
        src.path = dst
        return _pack_p9_msg(P9_RRENAME, tag, b"")

    def _handle_renameat(self, tag: int, body: bytes) -> bytes:
        (olddirfid,) = struct.unpack_from("<I", body, 0)
        oldname, offset = _unpack_p9_str(body, 4)
        (newdirfid,) = struct.unpack_from("<I", body, offset)
        newname, _ = _unpack_p9_str(body, offset + 4)
        old_dir = self._require_fid(olddirfid)
        new_dir = self._require_fid(newdirfid)
        if not old_dir.is_dir or not new_dir.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        old_dir_real = self._verify_real_parent_dir(old_dir)
        new_dir_real = self._verify_real_parent_dir(new_dir)
        for comp in (oldname, newname):
            self._validate_component(comp)
            if comp in (".", ".."):
                return self._error(tag, LINUX_EINVAL)
        src = old_dir_real / oldname
        dst = new_dir_real / newname
        if not _is_within_root(src, self.work_root) or not _is_within_root(dst, self.work_root):
            return self._error(tag, LINUX_EPERM)
        src_st = os.lstat(src)
        # R1-M1: Re-check symlink target against destination parent before moving!
        if stat.S_ISLNK(src_st.st_mode):
            raw_tgt = os.readlink(src)
            if raw_tgt.startswith("/") or ".." in raw_tgt.split("/"):
                return self._error(tag, LINUX_EPERM)
            if not _is_within_root(_realpath_strict(new_dir_real / raw_tgt), self.work_root):
                return self._error(tag, LINUX_EPERM)
        os.rename(src, dst)
        return _pack_p9_msg(P9_RRENAMEAT, tag, b"")

    def _handle_unlinkat(self, tag: int, body: bytes) -> bytes:
        (dirfid,) = struct.unpack_from("<I", body, 0)
        name, offset = _unpack_p9_str(body, 4)
        (flags,) = struct.unpack_from("<I", body, offset)
        parent = self._require_fid(dirfid)
        if not parent.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        parent_real = self._verify_real_parent_dir(parent)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = parent_real / name
        if target == self.work_root or not _is_within_root(target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        if flags & P9_AT_REMOVEDIR:
            os.rmdir(target)
        else:
            os.unlink(target)
        return _pack_p9_msg(P9_RUNLINKAT, tag, b"")

    def _handle_remove(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        state = self._require_fid(fid)
        checked, st = self._verify_real_path(state.path, allow_symlink_self=True)
        self._clunk_fid(fid)
        if checked == self.work_root or not _is_within_root(checked, self.work_root):
            return self._error(tag, LINUX_EPERM)
        if stat.S_ISDIR(st.st_mode):
            os.rmdir(checked)
        else:
            os.unlink(checked)
        return _pack_p9_msg(P9_RREMOVE, tag, b"")

    def _handle_fsync(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        state = self._require_fid(fid)
        if state.fd is not None:
            os.fsync(state.fd)
        return _pack_p9_msg(P9_RFSYNC, tag, b"")

    def _handle_statfs(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        state = self._require_fid(fid)
        self._verify_real_path(state.path, allow_symlink_self=True)
        vfs = os.statvfs(self.work_root)
        resp = struct.pack(
            "<IIQQQQQQI",
            P9_V9FS_MAGIC,
            vfs.f_bsize,
            vfs.f_blocks,
            vfs.f_bfree,
            vfs.f_bavail,
            vfs.f_files,
            vfs.f_ffree,
            0,
            vfs.f_namemax,
        )
        return _pack_p9_msg(P9_RSTATFS, tag, resp)


class NinePError(OSError):
    """Error returned by a `9p2000.L` server (`Rlerror`)."""

    def __init__(self, linux_errno: int, message: str = "") -> None:
        super().__init__(linux_errno, message or f"9p2000.L Rlerror errno={linux_errno}")
        self.linux_errno = linux_errno


class NineP2000LClient:
    """Lightweight pure-Python `9p2000.L` client over any packet send/recv transport."""

    def __init__(self, exchange: Callable[[bytes], bytes]) -> None:
        self._exchange = exchange
        self._tag = 1
        self._next_fid = 1
        self.msize = P9_DEFAULT_MSIZE

    def _next_tag(self) -> int:
        tag = self._tag
        self._tag = (self._tag % 0xFFFE) + 1
        return tag

    def alloc_fid(self) -> int:
        fid = self._next_fid
        self._next_fid += 1
        return fid

    def _rpc(self, msg_type: int, body: bytes, expected_resp: int, *, tag: int | None = None) -> bytes:
        use_tag = self._next_tag() if tag is None else tag
        req = _pack_p9_msg(msg_type, use_tag, body)
        raw = self._exchange(req)
        if len(raw) < 7:
            raise NinePError(LINUX_EIO, "truncated 9p response")
        size, rtype, rtag = struct.unpack_from("<IBH", raw, 0)
        if size != len(raw) or rtag != use_tag:
            raise NinePError(LINUX_EIO, f"mismatched 9p response header (type={rtype}, tag={rtag})")
        rbody = raw[7:]
        if rtype == P9_RLERROR:
            (err_code,) = struct.unpack_from("<I", rbody, 0)
            raise NinePError(err_code)
        if rtype != expected_resp:
            raise NinePError(LINUX_EIO, f"unexpected 9p response type {rtype} (expected {expected_resp})")
        return rbody

    def version(self, msize: int = P9_DEFAULT_MSIZE) -> tuple[int, str]:
        rbody = self._rpc(
            P9_TVERSION,
            struct.pack("<I", msize) + _pack_p9_str(P9_VERSION),
            P9_RVERSION,
            tag=P9_NOTAG,
        )
        (neg_msize,) = struct.unpack_from("<I", rbody, 0)
        ver_str, _ = _unpack_p9_str(rbody, 4)
        self.msize = neg_msize
        return neg_msize, ver_str

    def attach(self, fid: int | None = None, uname: str = "nonroot", aname: str = "/work") -> int:
        use_fid = self.alloc_fid() if fid is None else fid
        body = (
            struct.pack("<II", use_fid, P9_NOFID)
            + _pack_p9_str(uname)
            + _pack_p9_str(aname)
            + struct.pack("<I", 65532)
        )
        self._rpc(P9_TATTACH, body, P9_RATTACH)
        return use_fid

    def walk(self, fid: int, names: list[str], newfid: int | None = None) -> tuple[int, int]:
        use_newfid = self.alloc_fid() if newfid is None else newfid
        body = struct.pack("<IIH", fid, use_newfid, len(names)) + b"".join(_pack_p9_str(n) for n in names)
        rbody = self._rpc(P9_TWALK, body, P9_RWALK)
        (nwqid,) = struct.unpack_from("<H", rbody, 0)
        return use_newfid, nwqid

    def lopen(self, fid: int, flags: int = P9_DOTL_RDONLY) -> int:
        rbody = self._rpc(P9_TLOPEN, struct.pack("<II", fid, flags), P9_RLOPEN)
        (iounit,) = struct.unpack_from("<I", rbody, 13)
        return iounit

    def lcreate(self, dirfid: int, name: str, flags: int = P9_DOTL_RDWR | P9_DOTL_TRUNC, mode: int = 0o644) -> int:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + struct.pack("<III", flags, mode, 65532)
        rbody = self._rpc(P9_TLCREATE, body, P9_RLCREATE)
        (iounit,) = struct.unpack_from("<I", rbody, 13)
        return iounit

    def read(self, fid: int, offset: int = 0, count: int = 32768) -> bytes:
        rbody = self._rpc(P9_TREAD, struct.pack("<IQI", fid, offset, count), P9_RREAD)
        (dlen,) = struct.unpack_from("<I", rbody, 0)
        return rbody[4 : 4 + dlen]

    def write(self, fid: int, data: bytes, offset: int = 0) -> int:
        rbody = self._rpc(P9_TWRITE, struct.pack("<IQI", fid, offset, len(data)) + data, P9_RWRITE)
        (written,) = struct.unpack_from("<I", rbody, 0)
        return written

    def readdir(self, fid: int, offset: int = 0, count: int = 32768) -> list[str]:
        rbody = self._rpc(P9_TREADDIR, struct.pack("<IQI", fid, offset, count), P9_RREADDIR)
        (dlen,) = struct.unpack_from("<I", rbody, 0)
        blob = rbody[4 : 4 + dlen]
        pos = 0
        names: list[str] = []
        while pos < len(blob):
            pos += 13 + 8 + 1
            name, pos = _unpack_p9_str(blob, pos)
            names.append(name)
        return names

    def mkdir(self, dirfid: int, name: str, mode: int = 0o755) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + struct.pack("<II", mode, 65532)
        self._rpc(P9_TMKDIR, body, P9_RMKDIR)

    def symlink(self, dirfid: int, name: str, target: str) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + _pack_p9_str(target) + struct.pack("<I", 65532)
        self._rpc(P9_TSYMLINK, body, P9_RSYMLINK)

    def renameat(self, olddirfid: int, oldname: str, newdirfid: int, newname: str) -> None:
        body = (
            struct.pack("<I", olddirfid)
            + _pack_p9_str(oldname)
            + struct.pack("<I", newdirfid)
            + _pack_p9_str(newname)
        )
        self._rpc(P9_TRENAMEAT, body, P9_RRENAMEAT)

    def mknod(self, dirfid: int, name: str, mode: int = 0o600, major: int = 1, minor: int = 3) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + struct.pack("<IIII", mode, major, minor, 65532)
        self._rpc(P9_TMKNOD, body, P9_RMKNOD)

    def setattr_uid(self, fid: int, uid: int) -> None:
        body = struct.pack("<IIIIIQQQQQ", fid, P9_SETATTR_UID, 0, uid, 0, 0, 0, 0, 0, 0)
        self._rpc(P9_TSETATTR, body, P9_RSETATTR)

    def unlinkat(self, dirfid: int, name: str, flags: int = 0) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + struct.pack("<I", flags)
        self._rpc(P9_TUNLINKAT, body, P9_RUNLINKAT)

    def clunk(self, fid: int) -> None:
        self._rpc(P9_TCLUNK, struct.pack("<I", fid), P9_RCLUNK)
