# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184)
"""Non-root authenticated `exec` channel and pure-Python `9p2000.L` server jailed to `/work`.

Security invariants:
  - Runs strictly as unprivileged UID (65532 in container): zero `sshd`, zero `sudo`,
    zero `chown`/`setuid`, zero static SSH keys in `/work`.
  - `exec` channel builds a sanitized credential-free environment (blocking loader/agent-secret
    overrides) and jails `cwd` strictly inside `work_root`.
  - `9p2000.L` server validates every path component against `..` jail escapes and symlink
    escapes outside `work_root`, refuses `Tmknod` (device nodes) and `UID`/`GID` `setattr`,
    strips setuid/setgid/sticky bits on creation/chmod, and opens files with `O_NOFOLLOW`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import signal
import stat
import struct
import subprocess
import termios
import time
from typing import Awaitable, Callable, Mapping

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

MAX_EXEC_FRAME_BYTES = 1024 * 1024  # 1 MiB DoS cap per frame
MAX_EXEC_ARGV = 256
MAX_EXEC_ENV_VARS = 128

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


def resolve_jailed_path(work_root: Path, requested: str | None, *, allow_missing_leaf: bool = False) -> Path:
    """Resolves `requested` strictly inside `work_root`, refusing `..` or symlink escapes.

    Virtual `/work` prefix is mapped transparently onto `work_root` so in-tab callers
    using `--cwd /work/subdir` work identically in both container pods and local tests.
    """
    root_real = work_root.resolve()
    if requested is None or requested.strip() in ("", ".", "/work", "/work/"):
        return root_real

    raw = requested.strip()
    if "\x00" in raw:
        raise PermissionError("NUL byte in path refused")

    if raw.startswith("/work/"):
        rel_str = raw[len("/work/") :]
    elif raw.startswith("/"):
        # Allow exact resolved host path only if it already resides inside root_real.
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
        if nxt.is_symlink():
            target_real = nxt.resolve()
            if not _is_within_root(target_real, root_real):
                raise PermissionError(f"symlink {comp!r} escapes jailed /work root")
            cur = target_real
            continue
        if not nxt.exists():
            if allow_missing_leaf and is_last:
                cur = nxt
                break
            raise FileNotFoundError(f"path not found inside /work: {requested!r}")
        resolved_nxt = nxt.resolve()
        if not _is_within_root(resolved_nxt, root_real):
            raise PermissionError(f"resolved path escapes jailed /work root")
        cur = resolved_nxt

    if not allow_missing_leaf and not _is_within_root(cur.resolve(), root_real):
        raise PermissionError("resolved path escapes jailed /work root")
    return cur


def _is_within_root(candidate: Path, root_real: Path) -> bool:
    try:
        candidate.relative_to(root_real)
        return True
    except ValueError:
        return False


def build_exec_env(
    work_root: Path,
    slot_id: str,
    user_env: Mapping[str, object] | None = None,
    *,
    home_dir: Path | None = None,
    tmp_dir: Path | None = None,
) -> dict[str, str]:
    """Builds a sanitized, secret-free execution environment merged with safe caller vars."""
    safe_home = home_dir.resolve() if home_dir is not None else work_root.resolve()
    safe_tmp = tmp_dir.resolve() if tmp_dir is not None else Path("/tmp")
    env: dict[str, str] = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "TERM": "xterm-256color",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(safe_home),
        "TMPDIR": str(safe_tmp),
        "PWD": str(work_root.resolve()),
        "NEXUS_SLOT_ID": slot_id,
        "NEXUS_SANDBOX": "isolated",
        "NEXUS_WORK_DIR": str(work_root.resolve()),
    }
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
    except (PermissionError, FileNotFoundError) as exc:
        await send_frame(EXEC_ERROR, str(exc).encode("utf-8"))
        return

    raw_env = spec.get("env")
    user_env = raw_env if isinstance(raw_env, dict) else None
    env = build_exec_env(work_root, slot_id, user_env, home_dir=home_dir, tmp_dir=tmp_dir)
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
    except OSError as exc:
        await send_frame(EXEC_ERROR, f"exec failed: {exc}".encode("utf-8"))
        await send_frame(EXEC_EXIT, struct.pack("!i", 127))
        return

    async def _pump_stream(stream: asyncio.StreamReader | None, frame_type: int) -> None:
        if stream is None:
            return
        while True:
            chunk = await stream.read(16384)
            if not chunk:
                break
            await send_frame(frame_type, chunk)

    async def _pump_stdin() -> None:
        try:
            while True:
                frame = await recv_frame()
                if frame is None:
                    break
                mtype, data = frame
                if mtype == EXEC_STDIN:
                    if proc.stdin is not None and not proc.stdin.is_closing() and data:
                        proc.stdin.write(data)
                        await proc.stdin.drain()
                elif mtype == EXEC_STDIN_EOF:
                    if proc.stdin is not None and not proc.stdin.is_closing():
                        proc.stdin.write_eof()
                        proc.stdin.close()
                elif mtype == EXEC_SIGNAL and len(data) == 1:
                    sig_num = ALLOWED_EXEC_SIGNALS.get(data[0])
                    if sig_num is not None and proc.returncode is None:
                        try:
                            os.killpg(proc.pid, sig_num)
                        except OSError:
                            pass
        except (ConnectionError, BrokenPipeError, OSError):
            pass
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
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        await send_frame(EXEC_EXIT, struct.pack("!i", int(rc)))
    finally:
        stdin_task.cancel()
        stdout_task.cancel()
        stderr_task.cancel()
        if proc.returncode is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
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
    try:
        _set_pty_winsize(slave_fd, cols, rows)
        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(cwd),
            env=env,
            close_fds=True,
            preexec_fn=_make_ctty_preexec(slave_fd),
        )
    except OSError as exc:
        os.close(master_fd)
        os.close(slave_fd)
        await send_frame(EXEC_ERROR, f"pty exec failed: {exc}".encode("utf-8"))
        await send_frame(EXEC_EXIT, struct.pack("!i", 127))
        return
    os.close(slave_fd)

    loop = asyncio.get_running_loop()
    out_queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)
    os.set_blocking(master_fd, False)

    def _on_readable() -> None:
        try:
            chunk = os.read(master_fd, 16384)
        except BlockingIOError:
            return
        except OSError:
            chunk = b""
        if not chunk:
            try:
                loop.remove_reader(master_fd)
            except Exception:  # noqa: BLE001
                pass
            try:
                out_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass
            return
        try:
            out_queue.put_nowait(chunk)
        except asyncio.QueueFull:
            pass

    loop.add_reader(master_fd, _on_readable)

    async def _pump_pty_out() -> None:
        while True:
            chunk = await out_queue.get()
            if chunk is None:
                break
            await send_frame(EXEC_STDOUT, chunk)

    async def _pump_pty_in() -> None:
        while True:
            frame = await recv_frame()
            if frame is None:
                break
            mtype, data = frame
            if mtype == EXEC_STDIN and data:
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
                        return
            elif mtype == EXEC_RESIZE and len(data) == 4:
                new_cols, new_rows = struct.unpack("!HH", data)
                try:
                    _set_pty_winsize(master_fd, new_cols, new_rows)
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGWINCH)
                except OSError:
                    pass
            elif mtype == EXEC_SIGNAL and len(data) == 1:
                sig_num = ALLOWED_EXEC_SIGNALS.get(data[0])
                if sig_num is not None and proc.poll() is None:
                    try:
                        os.killpg(proc.pid, sig_num)
                    except OSError:
                        pass

    out_task = asyncio.create_task(_pump_pty_out())
    in_task = asyncio.create_task(_pump_pty_in())
    try:
        rc = await asyncio.to_thread(proc.wait)
        await asyncio.wait_for(out_task, timeout=2.0)
        await send_frame(EXEC_EXIT, struct.pack("!i", int(rc)))
    except asyncio.TimeoutError:
        await send_frame(EXEC_EXIT, struct.pack("!i", int(proc.returncode or 0)))
    finally:
        in_task.cancel()
        out_task.cancel()
        try:
            loop.remove_reader(master_fd)
        except Exception:  # noqa: BLE001
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                await asyncio.to_thread(proc.wait, 2.0)
            except Exception:  # noqa: BLE001
                pass
        await asyncio.gather(in_task, out_task, return_exceptions=True)


# ---------------------------------------------------------------------------
# Pure-Python Non-Root `9p2000.L` Server & Client (Jailed Strictly to `/work`)
# ---------------------------------------------------------------------------

P9_VERSION = "9P2000.L"
P9_MIN_MSIZE = 4096
P9_DEFAULT_MSIZE = 65536
P9_MAX_MSIZE = 1024 * 1024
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


class NineP2000LServer:
    """Pure-Python non-root `9p2000.L` filesystem server strictly jailed to `work_root`.

    Enforces:
      - Zero `chown` / `setuid` / `setgid` / device nodes (`Tmknod` refused with `EPERM`).
      - Zero `..` escapes above `work_root`.
      - Zero symlink escapes outside `work_root` (checked on walk, open, readlink, symlink, readdir).
      - `O_NOFOLLOW` on file opens to eliminate TOCTOU symlink-swap races.
    """

    def __init__(self, work_root: Path, *, uid: int = 65532, gid: int = 65532) -> None:
        self.work_root = work_root.resolve()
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

    def _check_path_safe(self, candidate: Path, *, allow_symlink_self: bool = False) -> os.stat_result:
        """Verifies `candidate` stays strictly inside `work_root` and is not a special device node."""
        if not _is_within_root(candidate, self.work_root):
            raise PermissionError("path escapes jailed /work root")
        st = os.lstat(candidate)
        if stat.S_ISLNK(st.st_mode):
            resolved = candidate.resolve()
            if not _is_within_root(resolved, self.work_root):
                raise PermissionError("symlink target escapes jailed /work root")
            if not allow_symlink_self:
                st = os.stat(resolved)
        if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode) or stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode):
            raise PermissionError("special device/FIFO/socket nodes are forbidden")
        return st

    def _step_component(self, cur: Path, comp: str) -> tuple[Path, os.stat_result]:
        self._validate_component(comp)
        if comp == ".":
            return cur, self._check_path_safe(cur, allow_symlink_self=True)
        if comp == "..":
            if cur == self.work_root:
                raise PermissionError("directory traversal above /work refused")
            nxt = cur.parent
            if not _is_within_root(nxt, self.work_root):
                raise PermissionError("directory traversal above /work refused")
            return nxt, self._check_path_safe(nxt, allow_symlink_self=True)

        nxt = cur / comp
        st_l = os.lstat(nxt)
        if stat.S_ISLNK(st_l.st_mode):
            resolved = nxt.resolve()
            if not _is_within_root(resolved, self.work_root):
                raise PermissionError("symlink escapes jailed /work root")
            return nxt, st_l
        resolved = nxt.resolve()
        if not _is_within_root(resolved, self.work_root):
            raise PermissionError("path escapes jailed /work root")
        if stat.S_ISBLK(st_l.st_mode) or stat.S_ISCHR(st_l.st_mode) or stat.S_ISFIFO(st_l.st_mode) or stat.S_ISSOCK(st_l.st_mode):
            raise PermissionError("special device nodes are forbidden")
        return resolved, st_l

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
        except OSError as exc:
            return self._error(tag, _os_errno_to_linux(exc))
        except (ValueError, struct.error):
            return self._error(tag, LINUX_EINVAL)

    def _handle_version(self, tag: int, body: bytes) -> bytes:
        (req_msize,) = struct.unpack_from("<I", body, 0)
        version_str, _ = _unpack_p9_str(body, 4)
        self.close()
        negotiated = max(P9_MIN_MSIZE, min(req_msize, P9_MAX_MSIZE))
        self.msize = negotiated
        if version_str == P9_VERSION:
            resp_ver = P9_VERSION
        else:
            resp_ver = "unknown"
        return _pack_p9_msg(P9_RVERSION, tag, struct.pack("<I", negotiated) + _pack_p9_str(resp_ver))

    def _handle_attach(self, tag: int, body: bytes) -> bytes:
        fid, _afid = struct.unpack_from("<II", body, 0)
        if fid == P9_NOFID or len(self._fids) >= self._max_fids:
            return self._error(tag, LINUX_EINVAL)
        self._clunk_fid(fid)
        st = os.lstat(self.work_root)
        self._fids[fid] = _NinePFid(path=self.work_root, is_dir=True)
        return _pack_p9_msg(P9_RATTACH, tag, _pack_qid(st))

    def _handle_walk(self, tag: int, body: bytes) -> bytes:
        fid, newfid, nwname = struct.unpack_from("<IIH", body, 0)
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

        cur = base.path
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
            if newfid != fid:
                self._clunk_fid(newfid)
            st_final = self._check_path_safe(cur, allow_symlink_self=True)
            self._fids[newfid] = _NinePFid(path=cur, is_dir=stat.S_ISDIR(st_final.st_mode))
        return _pack_p9_msg(P9_RWALK, tag, struct.pack("<H", len(qids)) + b"".join(qids))

    def _handle_getattr(self, tag: int, body: bytes) -> bytes:
        fid, req_mask = struct.unpack_from("<IQ", body, 0)
        state = self._require_fid(fid)
        st = self._check_path_safe(state.path, allow_symlink_self=True)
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
                self.uid,
                self.gid,
                st.st_nlink,
                0,  # rdev (zero device nodes)
                st.st_size,
                blksize,
                blocks,
                atime_sec,
                atime_nsec,
                mtime_sec,
                mtime_nsec,
                ctime_sec,
                ctime_nsec,
                0,  # btime_sec
                0,  # btime_nsec
                0,  # gen
            )
            + struct.pack("<Q", 0)  # data_version
        )
        return _pack_p9_msg(P9_RGETATTR, tag, resp)

    def _handle_setattr(self, tag: int, body: bytes) -> bytes:
        fid, valid, mode, _uid, _gid, size, atime_sec, atime_nsec, mtime_sec, mtime_nsec = struct.unpack_from(
            "<IIIIIQQQQQ", body, 0
        )
        state = self._require_fid(fid)
        self._check_path_safe(state.path)
        if valid & (P9_SETATTR_UID | P9_SETATTR_GID):
            # Non-root UID 65532 strictly forbids chown/setuid/setgid.
            return self._error(tag, LINUX_EPERM)
        if valid & P9_SETATTR_MODE:
            # Strip setuid, setgid, and sticky bits unconditionally.
            os.chmod(state.path, mode & 0o777)
        if valid & P9_SETATTR_SIZE:
            os.truncate(state.path, size)
        if valid & (P9_SETATTR_ATIME | P9_SETATTR_MTIME):
            st = os.stat(state.path)
            a_ns = st.st_atime_ns
            m_ns = st.st_mtime_ns
            now_ns = time.time_ns()
            if valid & P9_SETATTR_ATIME:
                a_ns = (atime_sec * 1_000_000_000 + atime_nsec) if (valid & P9_SETATTR_ATIME_SET) else now_ns
            if valid & P9_SETATTR_MTIME:
                m_ns = (mtime_sec * 1_000_000_000 + mtime_nsec) if (valid & P9_SETATTR_MTIME_SET) else now_ns
            if (valid & P9_SETATTR_ATIME_SET) or (valid & P9_SETATTR_MTIME_SET):
                os.utime(state.path, ns=(a_ns, m_ns))
            else:
                os.utime(state.path, None)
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
        st = self._check_path_safe(state.path, allow_symlink_self=True)
        if stat.S_ISLNK(st.st_mode):
            resolved = state.path.resolve()
            if not _is_within_root(resolved, self.work_root):
                return self._error(tag, LINUX_EPERM)
            target_path = resolved
            st = self._check_path_safe(target_path)
        else:
            target_path = state.path

        if state.fd is not None:
            os.close(state.fd)
            state.fd = None

        if stat.S_ISDIR(st.st_mode):
            state.is_dir = True
            state.open_flags = p9_flags
        else:
            if p9_flags & P9_DOTL_DIRECTORY:
                return self._error(tag, LINUX_ENOTDIR)
            os_flags = self._translate_open_flags(p9_flags)
            state.fd = os.open(target_path, os_flags)
            state.is_dir = False
            state.open_flags = p9_flags

        iounit = max(4096, self.msize - 24)
        return _pack_p9_msg(P9_RLOPEN, tag, _pack_qid(st) + struct.pack("<I", iounit))

    def _handle_lcreate(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        name, offset = _unpack_p9_str(body, 4)
        p9_flags, mode, _gid = struct.unpack_from("<III", body, offset)
        state = self._require_fid(fid)
        if not state.is_dir:
            return self._error(tag, LINUX_ENOTDIR)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = state.path / name
        if not _is_within_root(target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        if target.is_symlink():
            return self._error(tag, LINUX_EEXIST)
        os_flags = self._translate_open_flags(p9_flags) | os.O_CREAT
        if p9_flags & P9_DOTL_EXCL:
            os_flags |= os.O_EXCL
        safe_mode = (mode & 0o777) or 0o644
        fd = os.open(target, os_flags, safe_mode)
        if state.fd is not None:
            try:
                os.close(state.fd)
            except OSError:
                pass
        state.path = target.resolve()
        state.fd = fd
        state.is_dir = False
        state.open_flags = p9_flags
        st = os.fstat(fd)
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
        self._check_path_safe(state.path)
        max_bytes = max(0, min(count, self.msize - 11))

        entries: list[tuple[str, os.stat_result]] = []
        entries.append((".", os.lstat(state.path)))
        parent = state.path.parent if state.path != self.work_root else self.work_root
        entries.append(("..", os.lstat(parent)))
        for name in sorted(os.listdir(state.path)):
            child = state.path / name
            try:
                st = os.lstat(child)
                if stat.S_ISLNK(st.st_mode):
                    # Omit symlinks escaping work_root from directory listings fail-closed.
                    if not _is_within_root(child.resolve(), self.work_root):
                        continue
                entries.append((name, st))
            except OSError:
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
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = parent.path / name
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
        self._validate_component(name)
        if name in (".", "..") or not symtgt or "\x00" in symtgt:
            return self._error(tag, LINUX_EINVAL)
        # Refuse creating any symlink whose resolved destination escapes work_root.
        if symtgt.startswith("/"):
            return self._error(tag, LINUX_EPERM)
        candidate_target = (parent.path / symtgt).resolve()
        if not _is_within_root(candidate_target, self.work_root):
            return self._error(tag, LINUX_EPERM)
        link_path = parent.path / name
        if not _is_within_root(link_path, self.work_root):
            return self._error(tag, LINUX_EPERM)
        os.symlink(symtgt, link_path)
        st = os.lstat(link_path)
        return _pack_p9_msg(P9_RSYMLINK, tag, _pack_qid(st))

    def _handle_readlink(self, tag: int, body: bytes) -> bytes:
        (fid,) = struct.unpack_from("<I", body, 0)
        state = self._require_fid(fid)
        st = self._check_path_safe(state.path, allow_symlink_self=True)
        if not stat.S_ISLNK(st.st_mode):
            return self._error(tag, LINUX_EINVAL)
        target = os.readlink(state.path)
        if not _is_within_root(state.path.resolve(), self.work_root):
            return self._error(tag, LINUX_EPERM)
        return _pack_p9_msg(P9_RREADLINK, tag, _pack_p9_str(target))

    def _handle_rename(self, tag: int, body: bytes) -> bytes:
        fid, dfid = struct.unpack_from("<II", body, 0)
        name, _ = _unpack_p9_str(body, 8)
        src = self._require_fid(fid)
        dst_dir = self._require_fid(dfid)
        if src.path == self.work_root or not dst_dir.is_dir:
            return self._error(tag, LINUX_EPERM)
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        dst = dst_dir.path / name
        if not _is_within_root(dst, self.work_root):
            return self._error(tag, LINUX_EPERM)
        os.rename(src.path, dst)
        src.path = dst.resolve()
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
        for comp in (oldname, newname):
            self._validate_component(comp)
            if comp in (".", ".."):
                return self._error(tag, LINUX_EINVAL)
        src = old_dir.path / oldname
        dst = new_dir.path / newname
        if not _is_within_root(src, self.work_root) or not _is_within_root(dst, self.work_root):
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
        self._validate_component(name)
        if name in (".", ".."):
            return self._error(tag, LINUX_EINVAL)
        target = parent.path / name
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
        path = state.path
        self._clunk_fid(fid)
        if path == self.work_root or not _is_within_root(path, self.work_root):
            return self._error(tag, LINUX_EPERM)
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode):
            os.rmdir(path)
        else:
            os.unlink(path)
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
        self._check_path_safe(state.path, allow_symlink_self=True)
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
            0,  # fsid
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
        body = struct.pack("<II", use_fid, P9_NOFID) + _pack_p9_str(uname) + _pack_p9_str(aname) + struct.pack("<I", 65532)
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
            pos += 13 + 8 + 1  # qid(13) + offset(8) + type(1)
            name, pos = _unpack_p9_str(blob, pos)
            names.append(name)
        return names

    def mkdir(self, dirfid: int, name: str, mode: int = 0o755) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + struct.pack("<II", mode, 65532)
        self._rpc(P9_TMKDIR, body, P9_RMKDIR)

    def symlink(self, dirfid: int, name: str, target: str) -> None:
        body = struct.pack("<I", dirfid) + _pack_p9_str(name) + _pack_p9_str(target) + struct.pack("<I", 65532)
        self._rpc(P9_TSYMLINK, body, P9_RSYMLINK)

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
