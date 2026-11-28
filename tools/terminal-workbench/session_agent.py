#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Per-pod PTY/tmux session agent (runs inside each isolated Kata session pod on port 7682).

Security invariants:
  - Runs with zero Kubernetes API privileges (`automountServiceAccountToken: false`).
  - Loads its unique per-pod shared secret from a read-only Secret volume (`--secret-file`,
    mounted `0440` `root:65532` under kubelet `fsGroup: 65532` — safe because each pod gets a
    unique secret, holds zero K8s privileges, and latches immutably to one owner; env fallback is
    kept strictly for standalone offline tests).
  - On Linux, invokes `prctl(PR_SET_DUMPABLE, 0)` before spawning any user shell so same-UID child
    processes cannot read `/proc/1/{environ,mem}` or `ptrace` the agent process, and installs a
    `SIGCHLD` reaper so PID 1 never accumulates zombie children.
  - Verifies strict integer timestamp + single-use nonce + HMAC-SHA256 broker headers on every
    `WS /pty` upgrade, and permanently latches the first verified `(owner_sub_hash, session_id)`
    for the pod lifetime (refusing any other owner/session with `403 Forbidden`).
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
import shutil
import signal
import sys
import tempfile
import time
from typing import Mapping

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
from ws_protocol import (  # noqa: E402
    AsyncWebSocketServerConn,
    OP_BINARY,
    OP_TEXT,
    WebSocketClosed,
    WebSocketError,
    compute_accept_key,
    validate_ws_upgrade_headers,
)

AGENT_DEFAULT_PORT = 7682
MAX_CLOCK_SKEW_SECONDS = 30.0
MAX_AGENT_CLIENTS = 32
PR_SET_DUMPABLE = 4
OWNER_HASH_RE = re.compile(r"^[0-9a-f]{12}$")
SESSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{9,12}$")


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
) -> str:
    """Computes the canonical HMAC-SHA256 proof binding broker -> session_agent request headers."""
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
    ) -> None:
        if not secret and secret_file is not None:
            secret = Path(secret_file).read_text(encoding="utf-8").strip()
        if not secret or len(secret) < 32:
            raise ValueError("session_agent requires a non-empty per-pod secret (>= 32 chars)")
        self.host = host
        self.port = port
        self._secret = secret
        self._owns_scratch = scratch_dir is None
        if scratch_dir is None:
            self.scratch_dir = Path(tempfile.mkdtemp(prefix="nexus-agent-"))
        else:
            self.scratch_dir = scratch_dir.resolve()
            self.scratch_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.scratch_dir, 0o700)
        self.work_dir: Path | None = None
        if work_dir is not None:
            self.work_dir = work_dir.resolve()
            self.work_dir.mkdir(parents=True, exist_ok=True)

        use_tmux = backend_mode == "local-tmux" or (backend_mode == "auto" and shutil.which("tmux") is not None)
        if use_tmux:
            self.backend: RuntimeBackend = LocalTmuxBackend(
                warm_pool_size=0,
                state_dir=self.scratch_dir,
                workspace_template=workspace_template,
            )
        else:
            self.backend = LocalPtyBackend(
                warm_pool_size=0,
                state_dir=self.scratch_dir,
                workspace_template=workspace_template,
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

    def _verify_broker_headers(
        self,
        headers: Mapping[str, str],
        *,
        channel: str = "pty",
    ) -> tuple[str, str]:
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

        expected_sig = compute_agent_signature(
            self._secret, ts_str, nonce, session_id, owner_hash, channel=channel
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

        # Enforce immutable single-owner latch for the entire lifetime of this pod.
        if self._latched_owner is not None:
            if not hmac.compare_digest(
                self._latched_owner.encode("utf-8"), owner_hash.encode("utf-8")
            ) or not hmac.compare_digest(
                (self._latched_session_id or "").encode("utf-8"), session_id.encode("utf-8")
            ):
                raise PermissionError("403:session pod is permanently latched to another owner/session")

        return session_id, owner_hash

    async def _ensure_slot(self, owner_hash: str, session_id: str) -> SlotHandle:
        async with self._lock:
            if self._latched_owner is not None:
                if self._latched_owner != owner_hash or self._latched_session_id != session_id:
                    raise PermissionError("403:session pod is permanently latched to another owner/session")
            if self._slot is None:
                slot, _warm, _ms = await self.backend.claim_slot(owner_hash, session_id)
                if slot._pty_proc is not None and slot._pty_proc.pid:
                    register_tracked_child(slot._pty_proc.pid)
                self._slot = slot
                self._latched_owner = owner_hash
                self._latched_session_id = session_id
            return self._slot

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
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            if method == "GET" and target in ("/healthz", "/readyz"):
                payload = json.dumps(
                    {
                        "status": "ok",
                        "backend": self.backend.backend_name,
                        "latched": self._latched_owner is not None,
                        "clients": self._active_clients,
                    }
                ).encode("utf-8")
                await self._send_http(writer, 200, "OK", payload)
                return

            if method == "GET" and target in ("/pty", "/exec", "/9p"):
                channel = target[1:]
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
            # Never drop the None EOF sentinel even under output backpressure (M2).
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
        self._server = await asyncio.start_server(self._handle_connection, self.host, self.port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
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
    args = parser.parse_args(argv)
    return asyncio.run(_run_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
