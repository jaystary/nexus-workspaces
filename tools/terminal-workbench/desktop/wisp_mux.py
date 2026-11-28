# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184)
"""Broker-locked Wisp v1 binary multiplexer with strict virtual destination allowlist
and seamless 13-minute pre-expiry dual-socket WebSocket HANDOVER.

Wire framing matches Wisp v1 (`wisp-js`):
  [packet_type: uint8][stream_id: uint32 LE][payload...]
  - 0x01 CONNECT  (stream_id > 0): [stream_type: uint8][dest_port: uint16 LE][hostname: utf-8]
  - 0x02 DATA     (stream_id > 0): [raw stream payload bytes]
  - 0x03 CONTINUE (stream_id >= 0): [buffer_remaining: uint32 LE]
  - 0x04 CLOSE    (stream_id >= 0): [reason: uint8]
  - 0x05 HANDOVER (stream_id == 0): UTF-8 JSON {"prev_conn_id": ..., "epoch": ...}

Security invariants:
  - Fail-closed destination allowlist: permits ONLY virtual targets `pod:7682` (exec) and
    `pod:5640` (non-root 9p2000.L `/work`) routed solely to the caller's OWN bound session pod.
    Immediately rejects raw IPs (IPv4/IPv6, loopback, RFC1918, IMDS), external hosts,
    cluster DNS names, UDP streams, and disallowed ports with Wisp CLOSE (0x47).
  - Enforces hard WebSocket lifetime `<= 15m` (`900 s`) matching `apps-login --cookie-expire=15m`.
  - Dual-socket HANDOVER requires a freshly authenticated second WebSocket carrying the exact
    same `owner_sub_hash`, `session_id`, verified `Origin`, active `prev_conn_id`, and strictly
    increasing `epoch`. Atomically migrates all live upstream streams without TCP FIN/RST or
    dropped bytes, while still terminating un-handed-over (revoked) connections strictly at cap.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import secrets
import struct
import time
from typing import Awaitable, Callable, Mapping

try:
    from desktop.exec_9p import (
        ExecFrameDecoder,
        NineP2000LServer,
        NinePFrameDecoder,
        encode_exec_frame,
        run_exec_channel,
    )
    from ws_protocol import (
        AsyncWebSocketClient,
        AsyncWebSocketServerConn,
        OP_BINARY,
        OP_TEXT,
        WebSocketClosed,
        WebSocketError,
    )
except ImportError:
    from .exec_9p import (
        ExecFrameDecoder,
        NineP2000LServer,
        NinePFrameDecoder,
        encode_exec_frame,
        run_exec_channel,
    )
    from ..ws_protocol import (  # type: ignore[no-redef]
        AsyncWebSocketClient,
        AsyncWebSocketServerConn,
        OP_BINARY,
        OP_TEXT,
        WebSocketClosed,
        WebSocketError,
    )

# Wisp v1 packet type opcodes
WISP_PKT_CONNECT = 0x01
WISP_PKT_DATA = 0x02
WISP_PKT_CONTINUE = 0x03
WISP_PKT_CLOSE = 0x04
WISP_PKT_HANDOVER = 0x05  # Control extension on stream_id=0 for pre-expiry dual-socket handover

# Wisp v1 stream types
WISP_STREAM_TCP = 0x01
WISP_STREAM_UDP = 0x02

# Wisp v1 CLOSE reason codes
WISP_CLOSE_UNKNOWN = 0x01
WISP_CLOSE_VOLUNTARY = 0x02
WISP_CLOSE_UNEXPECTED = 0x03
WISP_CLOSE_INVALID_INFO = 0x41
WISP_CLOSE_UNREACHABLE = 0x42
WISP_CLOSE_TIMEOUT = 0x43
WISP_CLOSE_REFUSED = 0x44
WISP_CLOSE_BLOCKED = 0x47
WISP_CLOSE_THROTTLED = 0x48

WISP_INITIAL_BUFFER = 128
MAX_WISP_STREAMS_PER_SESSION = 32
MAX_WISP_OUTBOUND_QUEUE = 1024
WS_CLOSE_HANDOVER_COMPLETE = 4000
WS_CLOSE_AUTH_EXPIRED = 4401

# Strictly locked default virtual destinations (routed solely to caller's own bound pod)
POD_EXEC_DEST = ("pod", 7682)
POD_9P_DEST = ("pod", 5640)
DEFAULT_ALLOWED_DESTINATIONS: dict[tuple[str, int], str] = {
    POD_EXEC_DEST: "exec",
    POD_9P_DEST: "9p",
}


class WispProtocolError(Exception):
    """Malformed Wisp v1 wire packet."""


class WispDestinationBlockedError(Exception):
    """Raised when a Wisp CONNECT target is refused by the fail-closed destination allowlist."""

    def __init__(self, reason: str, close_code: int = WISP_CLOSE_BLOCKED) -> None:
        super().__init__(reason)
        self.close_code = close_code


def compute_handover_seconds(max_ws_lifetime_seconds: int) -> int:
    """Computes pre-expiry handover trigger time (780s / 13m for 900s / 15m cap)."""
    if max_ws_lifetime_seconds <= 2:
        return 1
    return max(1, min(max_ws_lifetime_seconds - 1, (max_ws_lifetime_seconds * 13) // 15))


def encode_wisp_packet(pkt_type: int, stream_id: int, payload: bytes = b"") -> bytes:
    return struct.pack("<BI", pkt_type & 0xFF, stream_id & 0xFFFFFFFF) + payload


def encode_wisp_connect(
    stream_id: int,
    hostname: str,
    port: int,
    *,
    stream_type: int = WISP_STREAM_TCP,
) -> bytes:
    host_bytes = hostname.encode("utf-8")
    payload = struct.pack("<BH", stream_type & 0xFF, port & 0xFFFF) + host_bytes
    return encode_wisp_packet(WISP_PKT_CONNECT, stream_id, payload)


def encode_wisp_data(stream_id: int, data: bytes) -> bytes:
    return encode_wisp_packet(WISP_PKT_DATA, stream_id, data)


def encode_wisp_continue(stream_id: int, buffer_remaining: int) -> bytes:
    return encode_wisp_packet(WISP_PKT_CONTINUE, stream_id, struct.pack("<I", buffer_remaining & 0xFFFFFFFF))


def encode_wisp_close(stream_id: int, reason: int = WISP_CLOSE_VOLUNTARY) -> bytes:
    return encode_wisp_packet(WISP_PKT_CLOSE, stream_id, struct.pack("<B", reason & 0xFF))


def encode_wisp_handover(prev_conn_id: str, epoch: int, seq: int = 0) -> bytes:
    body = json.dumps(
        {"prev_conn_id": prev_conn_id, "epoch": int(epoch), "seq": int(seq)},
        separators=(",", ":"),
    ).encode("utf-8")
    return encode_wisp_packet(WISP_PKT_HANDOVER, 0, body)


def decode_wisp_packet(raw: bytes) -> tuple[int, int, bytes]:
    if len(raw) < 5:
        raise WispProtocolError("Wisp packet shorter than 5-byte header")
    pkt_type, stream_id = struct.unpack_from("<BI", raw, 0)
    return pkt_type, stream_id, raw[5:]


def decode_wisp_connect_payload(payload: bytes) -> tuple[int, int, str]:
    if len(payload) < 4:
        raise WispProtocolError("Wisp CONNECT payload truncated")
    stream_type, port = struct.unpack_from("<BH", payload, 0)
    try:
        hostname = payload[3:].decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WispProtocolError("Wisp CONNECT hostname is not valid UTF-8") from exc
    return stream_type, port, hostname


def validate_wisp_destination(
    stream_type: int,
    hostname: str,
    port: int,
    *,
    allowed_destinations: Mapping[tuple[str, int], str] | None = None,
) -> str:
    """Strict fail-closed Wisp destination validator.

    Accepts ONLY TCP streams targeting exact allowlisted virtual destinations (default:
    `pod:7682` for exec and `pod:5640` for non-root 9p2000.L `/work`). Refuses every raw IP,
    IPv6 literal, loopback, RFC1918/IMDS address, external hostname, cluster DNS name, UDP
    stream, or unpermitted port.
    """
    if stream_type != WISP_STREAM_TCP:
        raise WispDestinationBlockedError("only TCP virtual Wisp streams are permitted", WISP_CLOSE_BLOCKED)
    if not (1 <= port <= 65535):
        raise WispDestinationBlockedError(f"invalid destination port {port}", WISP_CLOSE_INVALID_INFO)
    if not hostname or len(hostname) > 128:
        raise WispDestinationBlockedError("empty or oversized destination hostname", WISP_CLOSE_INVALID_INFO)
    if any(ch.isspace() or ord(ch) < 32 or ch in "/\\:@[]?#" for ch in hostname):
        raise WispDestinationBlockedError(f"disallowed character in Wisp destination {hostname!r}", WISP_CLOSE_BLOCKED)
    if hostname.endswith("."):
        raise WispDestinationBlockedError(f"trailing dot forbidden in Wisp destination {hostname!r}", WISP_CLOSE_BLOCKED)

    # Explicitly refuse any IPv4/IPv6 literal before allowlist lookup.
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        raise WispDestinationBlockedError(f"raw IP destination {hostname!r} is forbidden", WISP_CLOSE_BLOCKED)
    except ValueError:
        pass

    table = DEFAULT_ALLOWED_DESTINATIONS if allowed_destinations is None else allowed_destinations
    channel = table.get((hostname.lower(), int(port)))
    if channel is None:
        raise WispDestinationBlockedError(
            f"destination {hostname}:{port} is not in locked virtual allowlist",
            WISP_CLOSE_BLOCKED,
        )
    return channel


class WispUpstreamStream:
    """Base interface for an upstream channel bound to one Wisp stream_id."""

    async def write(self, data: bytes) -> None:
        raise NotImplementedError

    async def close(self) -> None:
        raise NotImplementedError


class _LocalExecWispStream(WispUpstreamStream):
    """In-process non-root `exec` stream for local backends (zero sshd, jailed to workspace_dir)."""

    def __init__(
        self,
        stream_id: int,
        work_root: Path,
        slot_id: str,
        home_dir: Path | None,
        tmp_dir: Path | None,
        on_data: Callable[[int, bytes], None],
        on_close: Callable[[int, int], None],
    ) -> None:
        self._stream_id = stream_id
        self._on_data = on_data
        self._on_close = on_close
        self._decoder = ExecFrameDecoder()
        self._in_queue: asyncio.Queue[tuple[int, bytes] | None] = asyncio.Queue(maxsize=256)
        self._closed = False
        self._task = asyncio.get_running_loop().create_task(
            self._run(work_root, slot_id, home_dir, tmp_dir)
        )

    async def _run(
        self,
        work_root: Path,
        slot_id: str,
        home_dir: Path | None,
        tmp_dir: Path | None,
    ) -> None:
        async def _recv_frame() -> tuple[int, bytes] | None:
            return await self._in_queue.get()

        async def _send_frame(msg_type: int, payload: bytes) -> None:
            if not self._closed:
                self._on_data(self._stream_id, encode_exec_frame(msg_type, payload))

        reason = WISP_CLOSE_VOLUNTARY
        try:
            await run_exec_channel(
                work_root,
                slot_id,
                _recv_frame,
                _send_frame,
                home_dir=home_dir,
                tmp_dir=tmp_dir,
            )
        except asyncio.CancelledError:
            return
        except Exception:  # noqa: BLE001
            reason = WISP_CLOSE_UNEXPECTED
        finally:
            if not self._closed:
                self._closed = True
                self._on_close(self._stream_id, reason)

    async def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        try:
            frames = self._decoder.feed(data)
        except ValueError:
            await self.close()
            self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
            return
        for frame in frames:
            await self._in_queue.put(frame)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._in_queue.put_nowait(None)
        except asyncio.QueueFull:
            pass
        self._task.cancel()
        try:
            await self._task
        except BaseException:
            pass


class _LocalNinePWispStream(WispUpstreamStream):
    """In-process non-root `9p2000.L` stream jailed strictly to `work_root`."""

    def __init__(
        self,
        stream_id: int,
        work_root: Path,
        on_data: Callable[[int, bytes], None],
        on_close: Callable[[int, int], None],
    ) -> None:
        self._stream_id = stream_id
        self._server = NineP2000LServer(work_root)
        self._decoder = NinePFrameDecoder()
        self._on_data = on_data
        self._on_close = on_close
        self._closed = False

    async def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        try:
            packets = self._decoder.feed(data)
        except ValueError:
            await self.close()
            self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
            return
        for pkt in packets:
            resp = await asyncio.to_thread(self._server.handle_packet, pkt)
            if not self._closed:
                self._on_data(self._stream_id, resp)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._server.close()


class _AgentWsWispStream(WispUpstreamStream):
    """Proxies a Wisp virtual stream (`pod:7682` or `pod:5640`) over the authenticated
    per-pod HMAC WebSocket channel to the caller's OWN Kata session pod's `session_agent`.
    """

    def __init__(
        self,
        stream_id: int,
        ws_client: AsyncWebSocketClient,
        on_data: Callable[[int, bytes], None],
        on_close: Callable[[int, int], None],
    ) -> None:
        self._stream_id = stream_id
        self._ws = ws_client
        self._on_data = on_data
        self._on_close = on_close
        self._closed = False
        self._reader_task = asyncio.get_running_loop().create_task(self._pump())

    async def _pump(self) -> None:
        reason = WISP_CLOSE_VOLUNTARY
        try:
            while not self._closed and not self._ws.closed:
                msg = await self._ws.recv()
                if msg.opcode == OP_BINARY and msg.payload:
                    self._on_data(self._stream_id, msg.payload)
        except (WebSocketClosed, WebSocketError):
            pass
        except asyncio.CancelledError:
            return
        except Exception:  # noqa: BLE001
            reason = WISP_CLOSE_UNEXPECTED
        finally:
            if not self._closed:
                self._closed = True
                self._on_close(self._stream_id, reason)

    async def write(self, data: bytes) -> None:
        if self._closed or self._ws.closed or not data:
            return
        await self._ws.send_binary(data)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._reader_task.cancel()
        try:
            await self._reader_task
        except BaseException:
            pass
        await self._ws.close(1000, "wisp stream closed")


StreamFactory = Callable[
    [str, int, Callable[[int, bytes], None], Callable[[int, int], None]],
    Awaitable[WispUpstreamStream],
]


@dataclass(eq=False)
class WispMuxSession:
    """Long-lived Wisp multiplexer state that survives 13m dual-socket WebSocket HANDOVER.

    All open virtual TCP streams (`pod:7682` exec, `pod:5640` 9p) stay attached to this
    object while `active_ws` swaps atomically from WS #1 (epoch N) to WS #2 (epoch N+1).
    """

    session_id: str
    owner_sub_hash: str
    conn_id: str
    epoch: int
    active_ws: AsyncWebSocketServerConn
    stream_factory: StreamFactory
    allowed_destinations: Mapping[tuple[str, int], str] = field(
        default_factory=lambda: DEFAULT_ALLOWED_DESTINATIONS
    )
    streams: dict[int, WispUpstreamStream] = field(default_factory=dict)
    outbound_queue: deque[bytes] = field(default_factory=deque)
    outbound_event: asyncio.Event = field(default_factory=asyncio.Event)
    handover_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    handover_pause: asyncio.Event = field(default_factory=asyncio.Event)
    writer_idle: asyncio.Event = field(default_factory=asyncio.Event)
    closed: bool = False
    handover_count: int = 0
    _writer_task: asyncio.Task[None] | None = None

    def __post_init__(self) -> None:
        self.handover_pause.set()
        self.writer_idle.set()

    def start_writer(self) -> None:
        if self._writer_task is None:
            self._writer_task = asyncio.get_running_loop().create_task(self._pump_outbound())

    def enqueue_outbound(self, packet: bytes) -> None:
        if self.closed:
            return
        if len(self.outbound_queue) >= MAX_WISP_OUTBOUND_QUEUE:
            # Backpressure cap: never unboundedly grow memory.
            self.outbound_queue.popleft()
        self.outbound_queue.append(packet)
        self.outbound_event.set()

    async def _pump_outbound(self) -> None:
        try:
            while not self.closed:
                await self.handover_pause.wait()
                if self.closed:
                    break
                if not self.outbound_queue:
                    self.outbound_event.clear()
                    if not self.outbound_queue:
                        await self.outbound_event.wait()
                        continue
                await self.handover_pause.wait()
                if self.closed or not self.outbound_queue:
                    continue

                pkt = self.outbound_queue.popleft()
                ws = self.active_ws
                self.writer_idle.clear()
                try:
                    if ws.closed:
                        # Re-queue packet so a concurrent handover delivers it on the new WS.
                        if not self.closed:
                            self.outbound_queue.appendleft(pkt)
                            await asyncio.sleep(0.005)
                        continue
                    await ws.send_binary(pkt)
                    if ws.closed and self.active_ws is not ws and not self.closed:
                        # Old WS dropped mid-write during handover: re-queue for new active_ws.
                        self.outbound_queue.appendleft(pkt)
                except Exception:  # noqa: BLE001
                    if not self.closed and self.active_ws is not ws:
                        self.outbound_queue.appendleft(pkt)
                finally:
                    self.writer_idle.set()
        except asyncio.CancelledError:
            return

    def _on_stream_data(self, stream_id: int, chunk: bytes) -> None:
        if self.closed or not chunk:
            return
        self.enqueue_outbound(encode_wisp_data(stream_id, chunk))

    def _on_stream_closed(self, stream_id: int, reason: int) -> None:
        self.streams.pop(stream_id, None)
        if not self.closed:
            self.enqueue_outbound(encode_wisp_close(stream_id, reason))

    async def handle_wisp_frame(self, raw: bytes) -> None:
        """Processes one client-to-broker Wisp v1 binary packet."""
        if self.closed:
            return
        try:
            pkt_type, stream_id, payload = decode_wisp_packet(raw)
        except WispProtocolError:
            return

        if pkt_type == WISP_PKT_CONNECT:
            if stream_id == 0:
                self.enqueue_outbound(encode_wisp_close(0, WISP_CLOSE_INVALID_INFO))
                return
            if stream_id in self.streams:
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_INVALID_INFO))
                return
            if len(self.streams) >= MAX_WISP_STREAMS_PER_SESSION:
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_THROTTLED))
                return
            try:
                stream_type, port, hostname = decode_wisp_connect_payload(payload)
                channel = validate_wisp_destination(
                    stream_type,
                    hostname,
                    port,
                    allowed_destinations=self.allowed_destinations,
                )
            except WispProtocolError:
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_INVALID_INFO))
                return
            except WispDestinationBlockedError as exc:
                self.enqueue_outbound(encode_wisp_close(stream_id, exc.close_code))
                return

            try:
                upstream = await self.stream_factory(
                    channel,
                    stream_id,
                    self._on_stream_data,
                    self._on_stream_closed,
                )
            except Exception:  # noqa: BLE001
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_UNREACHABLE))
                return

            self.streams[stream_id] = upstream
            self.enqueue_outbound(encode_wisp_continue(stream_id, WISP_INITIAL_BUFFER))
            return

        if pkt_type == WISP_PKT_DATA:
            upstream = self.streams.get(stream_id)
            if upstream is None:
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_UNEXPECTED))
                return
            try:
                await upstream.write(payload)
            except Exception:  # noqa: BLE001
                self.streams.pop(stream_id, None)
                await upstream.close()
                self.enqueue_outbound(encode_wisp_close(stream_id, WISP_CLOSE_UNEXPECTED))
            return

        if pkt_type == WISP_PKT_CLOSE:
            if stream_id == 0:
                await self.close_all()
                return
            upstream = self.streams.pop(stream_id, None)
            if upstream is not None:
                await upstream.close()
            return

        if pkt_type == WISP_PKT_CONTINUE:
            # Flow control hint from client; server honours stream liveness.
            return

    async def close_all(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.handover_pause.set()
        self.outbound_event.set()
        if self._writer_task is not None:
            self._writer_task.cancel()
            try:
                await self._writer_task
            except BaseException:
                pass
            self._writer_task = None
        streams = list(self.streams.values())
        self.streams.clear()
        if streams:
            await asyncio.gather(*(s.close() for s in streams), return_exceptions=True)


class WispMuxManager:
    """Manages active per-session Wisp multiplexers and atomic dual-socket HANDOVER."""

    def __init__(
        self,
        *,
        allowed_destinations: Mapping[tuple[str, int], str] | None = None,
    ) -> None:
        self._allowed = DEFAULT_ALLOWED_DESTINATIONS if allowed_destinations is None else dict(allowed_destinations)
        self._by_conn_id: dict[str, WispMuxSession] = {}
        self._by_session_id: dict[str, set[WispMuxSession]] = {}
        self._lock = asyncio.Lock()

    async def create_session(
        self,
        *,
        session_id: str,
        owner_sub_hash: str,
        epoch: int,
        ws: AsyncWebSocketServerConn,
        stream_factory: StreamFactory,
    ) -> WispMuxSession:
        conn_id = f"wconn-{secrets.token_hex(8)}"
        mux = WispMuxSession(
            session_id=session_id,
            owner_sub_hash=owner_sub_hash,
            conn_id=conn_id,
            epoch=epoch,
            active_ws=ws,
            stream_factory=stream_factory,
            allowed_destinations=self._allowed,
        )
        async with self._lock:
            self._by_conn_id[conn_id] = mux
            self._by_session_id.setdefault(session_id, set()).add(mux)
        mux.start_writer()
        return mux

    async def lookup_for_handover(
        self,
        *,
        prev_conn_id: str,
        session_id: str,
        owner_sub_hash: str,
        new_epoch: int,
    ) -> WispMuxSession | None:
        async with self._lock:
            mux = self._by_conn_id.get(prev_conn_id)
            if mux is None or mux.closed:
                return None
            if mux.session_id != session_id or mux.owner_sub_hash != owner_sub_hash:
                return None
            if new_epoch <= mux.epoch:
                return None
            return mux

    async def execute_handover(
        self,
        mux: WispMuxSession,
        *,
        prev_conn_id: str,
        new_epoch: int,
        new_ws: AsyncWebSocketServerConn,
    ) -> tuple[str, list[int], AsyncWebSocketServerConn]:
        """Atomically migrates all open Wisp streams from `old_ws` onto `new_ws` with zero drops."""
        new_conn_id = f"wconn-{secrets.token_hex(8)}"
        async with mux.handover_lock:
            if mux.closed or mux.conn_id != prev_conn_id or new_epoch <= mux.epoch:
                raise PermissionError("handover target is no longer active or epoch is stale")

            # 1. Pause outbound writer and wait for any in-flight write on old_ws to settle.
            mux.handover_pause.clear()
            try:
                await asyncio.wait_for(mux.writer_idle.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass

            old_ws = mux.active_ws
            # 2. Atomically bind new_ws and advance conn_id / epoch.
            mux.active_ws = new_ws
            mux.conn_id = new_conn_id
            mux.epoch = new_epoch
            mux.handover_count += 1
            migrated_ids = sorted(mux.streams.keys())

            async with self._lock:
                self._by_conn_id.pop(prev_conn_id, None)
                self._by_conn_id[new_conn_id] = mux

            # 3. Send explicit handover_ack + Wisp CONTINUE credits on new_ws BEFORE resuming drain.
            await new_ws.send_text(
                json.dumps(
                    {
                        "type": "handover_ack",
                        "conn_id": new_conn_id,
                        "prev_conn_id": prev_conn_id,
                        "session_id": mux.session_id,
                        "epoch": new_epoch,
                        "migrated_streams": migrated_ids,
                        "handover_count": mux.handover_count,
                    }
                )
            )
            for sid in migrated_ids:
                await new_ws.send_binary(encode_wisp_continue(sid, WISP_INITIAL_BUFFER))

            # 4. Resume outbound pump directly onto new_ws (draining any buffered upstream bytes!).
            mux.handover_pause.set()
            if mux.outbound_queue:
                mux.outbound_event.set()

        # 5. Cleanly retire old_ws outside handover_lock without touching any upstream streams.
        try:
            await old_ws.close(WS_CLOSE_HANDOVER_COMPLETE, "handover complete")
        except Exception:  # noqa: BLE001
            pass
        return new_conn_id, migrated_ids, old_ws

    async def release_if_active(self, mux: WispMuxSession, ws: AsyncWebSocketServerConn) -> None:
        """Tears down `mux` ONLY if `ws` is still its active WebSocket (no-op after handover)."""
        should_close = False
        async with mux.handover_lock:
            if mux.active_ws is ws:
                should_close = True
                async with self._lock:
                    self._by_conn_id.pop(mux.conn_id, None)
                    sess_set = self._by_session_id.get(mux.session_id)
                    if sess_set is not None:
                        sess_set.discard(mux)
                        if not sess_set:
                            self._by_session_id.pop(mux.session_id, None)
        if should_close:
            await mux.close_all()

    async def close_for_session(self, session_id: str) -> None:
        """Closes all active Wisp multiplexers attached to `session_id` (on DELETE or reset)."""
        async with self._lock:
            muxes = list(self._by_session_id.pop(session_id, set()))
            for mux in muxes:
                self._by_conn_id.pop(mux.conn_id, None)
        for mux in muxes:
            ws = mux.active_ws
            await mux.close_all()
            try:
                await ws.close(1000, "session closed")
            except Exception:  # noqa: BLE001
                pass

    async def shutdown(self) -> None:
        async with self._lock:
            all_muxes = list(self._by_conn_id.values())
            self._by_conn_id.clear()
            self._by_session_id.clear()
        for mux in all_muxes:
            ws = mux.active_ws
            await mux.close_all()
            try:
                await ws.close(1000, "broker shutting down")
            except Exception:  # noqa: BLE001
                pass


def build_local_stream_factory(
    work_root: Path,
    slot_id: str,
    *,
    home_dir: Path | None = None,
    tmp_dir: Path | None = None,
) -> StreamFactory:
    """Builds a local in-process stream factory for `exec` (`pod:7682`) and `9p` (`pod:5640`)."""

    async def _factory(
        channel: str,
        stream_id: int,
        on_data: Callable[[int, bytes], None],
        on_close: Callable[[int, int], None],
    ) -> WispUpstreamStream:
        if channel == "exec":
            return _LocalExecWispStream(stream_id, work_root, slot_id, home_dir, tmp_dir, on_data, on_close)
        if channel == "9p":
            return _LocalNinePWispStream(stream_id, work_root, on_data, on_close)
        raise WispDestinationBlockedError(f"unsupported local Wisp channel {channel!r}")

    return _factory


def build_agent_ws_stream_factory(
    open_agent_ws: Callable[[str], Awaitable[AsyncWebSocketClient]],
) -> StreamFactory:
    """Builds a Kubernetes pod stream factory connecting strictly to the caller's own `session_agent`."""

    async def _factory(
        channel: str,
        stream_id: int,
        on_data: Callable[[int, bytes], None],
        on_close: Callable[[int, int], None],
    ) -> WispUpstreamStream:
        if channel not in ("exec", "9p"):
            raise WispDestinationBlockedError(f"unsupported agent Wisp channel {channel!r}")
        ws_client = await open_agent_ws(channel)
        return _AgentWsWispStream(stream_id, ws_client, on_data, on_close)

    return _factory


async def serve_wisp_connection(
    *,
    manager: WispMuxManager,
    ws: AsyncWebSocketServerConn,
    session_id: str,
    owner_sub_hash: str,
    epoch: int,
    handover_prev_conn_id: str | None,
    stream_factory: StreamFactory,
    max_ws_lifetime_seconds: int,
    ws_close_timeout: float = 2.0,
    on_activity: Callable[[], None] | None = None,
) -> None:
    """Runs the full lifecycle of a single Wisp WebSocket (initial or pre-expiry HANDOVER)."""
    ws_deadline = time.monotonic() + float(max_ws_lifetime_seconds)
    handover_at = compute_handover_seconds(max_ws_lifetime_seconds)
    mux: WispMuxSession | None = None

    try:
        if handover_prev_conn_id:
            target = await manager.lookup_for_handover(
                prev_conn_id=handover_prev_conn_id,
                session_id=session_id,
                owner_sub_hash=owner_sub_hash,
                new_epoch=epoch,
            )
            if target is None:
                await ws.close(4404, "handover target missing or invalid")
                return

            await ws.send_text(
                json.dumps(
                    {
                        "type": "wisp_ready",
                        "session_id": session_id,
                        "epoch": epoch,
                        "awaiting_handover": True,
                        "prev_conn_id": handover_prev_conn_id,
                        "max_ws_lifetime_seconds": max_ws_lifetime_seconds,
                        "handover_at_seconds": handover_at,
                    }
                )
            )
            await ws.send_binary(encode_wisp_continue(0, WISP_INITIAL_BUFFER))

            # Wait up to 10s (bounded by ws_deadline) for the explicit HANDOVER frame.
            handover_wait = min(10.0, max(0.1, ws_deadline - time.monotonic()))
            try:
                first_msg = await asyncio.wait_for(ws.recv(), timeout=handover_wait)
            except asyncio.TimeoutError:
                await ws.close(4408, "handover frame timeout")
                return

            ho_prev = ""
            ho_epoch = -1
            if first_msg.opcode == OP_BINARY:
                try:
                    ptype, sid, payload = decode_wisp_packet(first_msg.payload)
                except WispProtocolError:
                    await ws.close(1002, "malformed handover packet")
                    return
                if ptype != WISP_PKT_HANDOVER or sid != 0:
                    await ws.close(1002, "expected WISP HANDOVER packet")
                    return
                try:
                    meta = json.loads(payload.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    await ws.close(1002, "invalid handover JSON")
                    return
                if isinstance(meta, dict):
                    ho_prev = str(meta.get("prev_conn_id") or "")
                    try:
                        ho_epoch = int(meta.get("epoch", -1))
                    except (TypeError, ValueError):
                        await ws.close(1002, "invalid handover epoch")
                        return
            elif first_msg.opcode == OP_TEXT:
                try:
                    meta = json.loads(first_msg.text)
                except Exception:  # noqa: BLE001
                    await ws.close(1002, "invalid handover JSON")
                    return
                if not isinstance(meta, dict) or str(meta.get("type", "")).upper() != "HANDOVER":
                    await ws.close(1002, "expected HANDOVER control frame")
                    return
                ho_prev = str(meta.get("prev_conn_id") or "")
                try:
                    ho_epoch = int(meta.get("epoch", -1))
                except (TypeError, ValueError):
                    await ws.close(1002, "invalid handover epoch")
                    return
            else:
                await ws.close(1002, "unexpected frame during handover")
                return

            if ho_prev != handover_prev_conn_id or ho_epoch != epoch:
                await ws.close(4403, "handover frame parameters mismatch upgrade query")
                return

            try:
                await manager.execute_handover(
                    target,
                    prev_conn_id=handover_prev_conn_id,
                    new_epoch=epoch,
                    new_ws=ws,
                )
            except PermissionError as exc:
                await ws.close(4403, str(exc))
                return
            mux = target
        else:
            mux = await manager.create_session(
                session_id=session_id,
                owner_sub_hash=owner_sub_hash,
                epoch=epoch,
                ws=ws,
                stream_factory=stream_factory,
            )
            await ws.send_text(
                json.dumps(
                    {
                        "type": "wisp_ready",
                        "conn_id": mux.conn_id,
                        "session_id": session_id,
                        "epoch": epoch,
                        "awaiting_handover": False,
                        "max_ws_lifetime_seconds": max_ws_lifetime_seconds,
                        "handover_at_seconds": handover_at,
                    }
                )
            )
            await ws.send_binary(encode_wisp_continue(0, WISP_INITIAL_BUFFER))

        async def _expire_ws() -> None:
            # Only expire if this socket is still active (never expire a superseded socket as auth error).
            if mux is not None and mux.active_ws is not ws:
                return
            try:
                await asyncio.wait_for(
                    ws.send_text(
                        json.dumps(
                            {
                                "type": "auth_expired",
                                "session_id": session_id,
                                "reason": "max websocket lifetime reached; re-authenticate",
                            }
                        )
                    ),
                    timeout=ws_close_timeout,
                )
            except Exception:  # noqa: BLE001
                pass
            await ws.close(WS_CLOSE_AUTH_EXPIRED, "auth expired")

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
            if on_activity is not None:
                on_activity()
            if msg.opcode == OP_BINARY:
                await mux.handle_wisp_frame(msg.payload)
            elif msg.opcode == OP_TEXT:
                try:
                    ctrl = json.loads(msg.text)
                except json.JSONDecodeError:
                    continue
                if isinstance(ctrl, dict) and ctrl.get("type") == "ping":
                    await ws.send_text(json.dumps({"type": "pong", "epoch": mux.epoch}))
    except (WebSocketClosed, WebSocketError):
        pass
    finally:
        if mux is not None:
            await manager.release_if_active(mux, ws)
        await ws.close(1000, "")
