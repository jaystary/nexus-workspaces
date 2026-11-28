# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c, #184)
"""Broker-locked Wisp v1 binary multiplexer with strict virtual destination allowlist,
byte-budget async backpressure, CONTINUE flow-control credit refills, independent
<= 15m hard deadline timer, and bidirectional-fenced 13m pre-expiry dual-socket HANDOVER.

Wire framing matches Wisp v1 (`wisp-js`):
  [packet_type: uint8][stream_id: uint32 LE][payload...]
  - 0x01 CONNECT  (stream_id > 0): [stream_type: uint8][dest_port: uint16 LE][hostname: utf-8]
  - 0x02 DATA     (stream_id > 0): [raw stream payload bytes]
  - 0x03 CONTINUE (stream_id >= 0): [buffer_remaining: uint32 LE]
  - 0x04 CLOSE    (stream_id >= 0): [reason: uint8]
  - 0x05 HANDOVER (stream_id == 0): UTF-8 JSON {"prev_conn_id": ..., "epoch": ..., "client_fence": bool}

Security invariants:
  - Fail-closed destination allowlist: permits ONLY virtual targets `pod:7682` (exec) and
    `pod:5640` (non-root 9p2000.L `/work`) routed solely to the caller's OWN bound session pod.
    Immediately rejects raw IPs (IPv4/IPv6, loopback, RFC1918, IMDS), external hosts,
    cluster DNS names, UDP streams, and disallowed ports with Wisp CLOSE (0x47).
  - Enforces hard WebSocket lifetime `<= 15m` (`900 s`) via an independent `loop.call_at`
    deadline timer matching `apps-login --cookie-expire=15m`.
  - Dual-socket HANDOVER enforces an explicit bidirectional ordering fence (`handover_client_fence`
    on old WS -> serialized `inbound_lock` -> `handover_server_fence` on old WS -> atomic swap ->
    `handover_ack` on new WS -> old WS close `4000`), guaranteeing zero dropped or reordered bytes.
  - Enforces a strict per-mux outbound byte budget (`8 MiB`) with async backpressure instead of
    silently dropping binary packets via `popleft()`.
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
        BoundedExecInputQueue,
        ExecFrameDecoder,
        MAX_EXEC_INBOUND_BYTES,
        NineP2000LServer,
        NinePFrameDecoder,
        encode_exec_frame,
        run_exec_channel,
    )
    from ws_protocol import (
        AsyncWebSocketClient,
        AsyncWebSocketServerConn,
        MAX_FRAME_BYTES,
        OP_BINARY,
        OP_TEXT,
        WebSocketClosed,
        WebSocketError,
    )
except ImportError:
    from .exec_9p import (
        BoundedExecInputQueue,
        ExecFrameDecoder,
        MAX_EXEC_INBOUND_BYTES,
        NineP2000LServer,
        NinePFrameDecoder,
        encode_exec_frame,
        run_exec_channel,
    )
    from ..ws_protocol import (  # type: ignore[no-redef]
        AsyncWebSocketClient,
        AsyncWebSocketServerConn,
        MAX_FRAME_BYTES,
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

WISP_INITIAL_BUFFER = 64  # Aligned to 8 MiB stdin queue (64 x 64 KiB = 4 MiB, 2x byte headroom — R4-M1)
WISP_CONTINUE_REFILL_THRESHOLD = WISP_INITIAL_BUFFER // 2
WISP_EXPECTED_PACKET_BYTES = 64 * 1024  # Used to bound CONTINUE credits against free queue bytes (R4-M1)
MAX_WISP_STREAMS_PER_SESSION = 32
MAX_WISP_OUTBOUND_BYTES = 8 * 1024 * 1024  # 8 MiB per-mux outbound memory cap (R1-H2)
MAX_WISP_STREAM_QUEUED_BYTES = 4 * 1024 * 1024  # 4 MiB per-stream outbound cap
MAX_WISP_CONTROL_QUEUE_BYTES = 256 * 1024  # 256 KiB per-mux control packet cap (R2-M2)
MAX_WISP_DATA_CHUNK_BYTES = MAX_FRAME_BYTES - 16  # Guaranteed to fit inside WS MAX_FRAME_BYTES with 5-byte Wisp header
OUTBOUND_BACKPRESSURE_TIMEOUT_SECONDS = 10.0
HANDOVER_CLIENT_FENCE_TIMEOUT_SECONDS = 2.0
HANDOVER_INBOUND_LOCK_TIMEOUT_SECONDS = 2.0
WS_CLOSE_HANDOVER_COMPLETE = 4000
WS_CLOSE_AUTH_EXPIRED = 4401

# Strictly locked default virtual destinations (routed solely to caller's own bound pod)
POD_EXEC_DEST = ("pod", 7682)
POD_9P_DEST = ("pod", 5640)
GATEWAY_PROXY_DEST = ("gateway", 8443)
DEFAULT_ALLOWED_DESTINATIONS: dict[tuple[str, int], str] = {
    POD_EXEC_DEST: "exec",
    POD_9P_DEST: "9p",
}
# Opt-in virtual destination set used strictly when `codexMode == "tab"` (broker-locked gateway proxy).
TAB_ALLOWED_DESTINATIONS: dict[tuple[str, int], str] = {
    POD_EXEC_DEST: "exec",
    POD_9P_DEST: "9p",
    GATEWAY_PROXY_DEST: "gateway",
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


def encode_wisp_handover(
    prev_conn_id: str,
    epoch: int,
    seq: int = 0,
    *,
    client_fence: bool = False,
) -> bytes:
    body = json.dumps(
        {
            "prev_conn_id": prev_conn_id,
            "epoch": int(epoch),
            "seq": int(seq),
            "client_fence": bool(client_fence),
        },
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
    """Strict fail-closed Wisp destination validator."""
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


OnStreamDataAsync = Callable[[int, bytes], Awaitable[bool]]
OnStreamCloseAsync = Callable[[int, int], Awaitable[None]]
OnStreamConsumedAsync = Callable[[int, int, "WispUpstreamStream | None"], Awaitable[None]]


class WispUpstreamStream:
    """Base interface for an upstream channel bound to one Wisp stream_id."""

    self_reports_consumption: bool = False
    _on_consumed: OnStreamConsumedAsync | None = None

    def set_on_consumed(self, callback: OnStreamConsumedAsync | None) -> None:
        self._on_consumed = callback

    def free_input_bytes(self) -> int | None:
        return None

    async def write(self, data: bytes) -> None:
        raise NotImplementedError

    async def close(self) -> None:
        raise NotImplementedError


class _LocalExecWispStream(WispUpstreamStream):
    """In-process non-root `exec` stream with packet/byte-bounded stdin & consumption-based CONTINUE credits."""

    self_reports_consumption: bool = True

    def __init__(
        self,
        stream_id: int,
        work_root: Path,
        slot_id: str,
        home_dir: Path | None,
        tmp_dir: Path | None,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
        *,
        extra_env: Mapping[str, str] | None = None,
    ) -> None:
        self._stream_id = stream_id
        self._on_data = on_data
        self._on_close = on_close
        self._extra_env = dict(extra_env) if extra_env else None
        self._on_consumed: OnStreamConsumedAsync | None = None
        self._decoder = ExecFrameDecoder(max_frame_bytes=MAX_EXEC_INBOUND_BYTES)
        self._in_queue = BoundedExecInputQueue()
        self._pending_packets = 0
        self._closed = False
        self._task = asyncio.get_running_loop().create_task(
            self._run(work_root, slot_id, home_dir, tmp_dir)
        )

    def free_input_bytes(self) -> int | None:
        return self._in_queue.free_bytes()

    async def _run(
        self,
        work_root: Path,
        slot_id: str,
        home_dir: Path | None,
        tmp_dir: Path | None,
    ) -> None:
        async def _recv_frame() -> tuple[int, bytes] | None:
            frame, pkt_credit = await self._in_queue.get()
            if pkt_credit > 0 and self._on_consumed is not None and not self._closed:
                await self._on_consumed(self._stream_id, pkt_credit, self)
            return frame

        async def _send_frame(msg_type: int, payload: bytes) -> None:
            if not self._closed:
                ok = await self._on_data(self._stream_id, encode_exec_frame(msg_type, payload))
                if not ok:
                    # R2-H3: Do NOT set _closed here so close() still cancels/reaps _task cleanly!
                    raise ConnectionError("wisp stream throttled or closed")

        reason = WISP_CLOSE_VOLUNTARY
        try:
            await run_exec_channel(
                work_root,
                slot_id,
                _recv_frame,
                _send_frame,
                home_dir=home_dir,
                tmp_dir=tmp_dir,
                extra_env=self._extra_env,
            )
        except asyncio.CancelledError:
            return
        except ConnectionError:
            reason = WISP_CLOSE_THROTTLED
        except Exception:  # noqa: BLE001
            reason = WISP_CLOSE_UNEXPECTED
        finally:
            was_closed = self._closed
            self._closed = True
            self._in_queue.close()
            # R2-H3: _on_stream_data already emitted WISP_CLOSE_THROTTLED once on backpressure failure.
            if not was_closed and reason != WISP_CLOSE_THROTTLED:
                await self._on_close(self._stream_id, reason)

    async def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        # R5-M1 / L2: Enforce <= MAX_EXEC_INBOUND_BYTES (64 KiB) per inbound exec Wisp packet.
        if len(data) > MAX_EXEC_INBOUND_BYTES:
            await self.close()
            await self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
            return
        try:
            frames = self._decoder.feed(data)
        except ValueError:
            await self.close()
            await self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
            return
        # R5-M1: Hold credit across partial-frame packets until a decoded frame is actually consumed!
        self._pending_packets += 1
        if not frames:
            return
        pkt_credit_batch = self._pending_packets
        self._pending_packets = 0
        last_idx = len(frames) - 1
        for idx, frame in enumerate(frames):
            pkt_credit = pkt_credit_batch if idx == last_idx else 0
            try:
                # R2-M3 / R4-M1: Enforce 256-packet + 8 MiB byte cap without blocking inbound_lock;
                # compliant clients honoring 64-packet CONTINUE credits stay strictly within budget.
                self._in_queue.put_nowait(frame, pkt_credit=pkt_credit)
            except asyncio.QueueFull:
                await self.close()
                await self._on_close(self._stream_id, WISP_CLOSE_THROTTLED)
                return

    async def close(self) -> None:
        self._closed = True
        self._in_queue.put_disconnect_nowait()
        # R2-H3: Always cancel and await _task whenever still running (even if _closed was already True).
        if not self._task.done() and asyncio.current_task() is not self._task:
            self._task.cancel()
            try:
                await self._task
            except BaseException:
                pass


class _LocalNinePWispStream(WispUpstreamStream):
    """In-process non-root `9p2000.L` stream serialized by an asyncio.Lock (R1-H1 + L6)."""

    def __init__(
        self,
        stream_id: int,
        work_root: Path,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
    ) -> None:
        self._stream_id = stream_id
        self._server = NineP2000LServer(work_root)
        self._decoder = NinePFrameDecoder()
        self._on_data = on_data
        self._on_close = on_close
        self._op_lock = asyncio.Lock()
        self._closed = False

    async def write(self, data: bytes) -> None:
        if self._closed or not data:
            return
        async with self._op_lock:
            if self._closed:
                return
            try:
                packets = self._decoder.feed(data)
            except ValueError:
                self._closed = True
                self._server.close()
                await self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
                return
            for pkt in packets:
                if self._closed:
                    return
                resp = await asyncio.to_thread(self._server.handle_packet, pkt)
                if not self._closed:
                    ok = await self._on_data(self._stream_id, resp)
                    if not ok:
                        self._closed = True
                        self._server.close()
                        return

    async def close(self) -> None:
        async with self._op_lock:
            if self._closed:
                return
            self._closed = True
            self._server.close()


class _AgentWsWispStream(WispUpstreamStream):
    """Proxies a Wisp virtual stream (`pod:7682` or `pod:5640`) over the authenticated
    per-pod HMAC WebSocket channel to the caller's OWN Kata session pod with async backpressure.
    """

    self_reports_consumption: bool = True

    def __init__(
        self,
        stream_id: int,
        ws_client: AsyncWebSocketClient,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
        *,
        channel: str = "exec",
    ) -> None:
        self._stream_id = stream_id
        self._ws = ws_client
        self._channel = channel
        self._on_data = on_data
        self._on_close = on_close
        self._on_consumed: OnStreamConsumedAsync | None = None
        self._remote_free_bytes: int | None = None
        self._closed = False
        self._reader_task = asyncio.get_running_loop().create_task(self._pump())

    def free_input_bytes(self) -> int | None:
        return self._remote_free_bytes

    async def _pump(self) -> None:
        reason = WISP_CLOSE_VOLUNTARY
        try:
            while not self._closed and not self._ws.closed:
                msg = await self._ws.recv()
                if msg.opcode == OP_BINARY and msg.payload:
                    # Backpressure awaits outbound byte budget before reading next upstream WS frame (R1-H2).
                    ok = await self._on_data(self._stream_id, msg.payload)
                    if not ok:
                        reason = WISP_CLOSE_THROTTLED
                        return
                elif msg.opcode == OP_TEXT and self._on_consumed is not None:
                    # R3-M1 / L5: Grant Wisp CONTINUE credits strictly as session_agent consumes inbound packets.
                    try:
                        ctrl = json.loads(msg.text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(ctrl, dict) and ctrl.get("type") == "stream_consumed":
                        try:
                            pkts = int(ctrl.get("packets", 0))
                        except (TypeError, ValueError, OverflowError):
                            pkts = 0
                        raw_free = ctrl.get("free_bytes")
                        if raw_free is not None:
                            try:
                                self._remote_free_bytes = max(0, int(raw_free))
                            except (TypeError, ValueError, OverflowError):
                                pass
                        if pkts > 0:
                            await self._on_consumed(self._stream_id, pkts, self)
        except (WebSocketClosed, WebSocketError):
            pass
        except asyncio.CancelledError:
            return
        except Exception:  # noqa: BLE001
            reason = WISP_CLOSE_UNEXPECTED
        finally:
            was_closed = self._closed
            self._closed = True
            # R2-H3 / L-c: Unconditionally close upstream agent WS so transport and _active_clients slot never leak!
            try:
                await self._ws.close(1000, "wisp stream closed")
            except Exception:  # noqa: BLE001
                pass
            # R2-H3: _on_stream_data already emitted WISP_CLOSE_THROTTLED once on backpressure failure.
            if not was_closed and reason != WISP_CLOSE_THROTTLED:
                await self._on_close(self._stream_id, reason)

    async def write(self, data: bytes) -> None:
        if self._closed or self._ws.closed or not data:
            return
        # R5-M1 / L2: Enforce <= MAX_EXEC_INBOUND_BYTES (64 KiB) for exec (leaving 9p 512 KiB P9_MAX_MSIZE untouched!).
        if self._channel == "exec" and len(data) > MAX_EXEC_INBOUND_BYTES:
            await self.close()
            await self._on_close(self._stream_id, WISP_CLOSE_INVALID_INFO)
            return
        await self._ws.send_binary(data)

    async def close(self) -> None:
        self._closed = True
        if not self._reader_task.done() and asyncio.current_task() is not self._reader_task:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except BaseException:
                pass
        # L-c: Call close unconditionally so writer transport aborts cleanly even if _pump was cancelled mid-close.
        try:
            await self._ws.close(1000, "wisp stream closed")
        except Exception:  # noqa: BLE001
            pass


StreamFactory = Callable[
    [str, int, OnStreamDataAsync, OnStreamCloseAsync],
    Awaitable[WispUpstreamStream],
]


@dataclass(eq=False)
class WispMuxSession:
    """Long-lived Wisp multiplexer state surviving 13m bidirectional-fenced WS HANDOVER."""

    session_id: str
    owner_sub_hash: str
    conn_id: str
    epoch: int
    active_ws: AsyncWebSocketServerConn
    stream_factory: StreamFactory
    allowed_destinations: Mapping[tuple[str, int], str] = field(
        default_factory=lambda: DEFAULT_ALLOWED_DESTINATIONS
    )
    max_outbound_bytes: int = MAX_WISP_OUTBOUND_BYTES
    max_stream_queued_bytes: int = MAX_WISP_STREAM_QUEUED_BYTES
    max_control_queue_bytes: int = MAX_WISP_CONTROL_QUEUE_BYTES
    outbound_backpressure_timeout: float = OUTBOUND_BACKPRESSURE_TIMEOUT_SECONDS
    on_activity: Callable[[], None] | None = None
    streams: dict[int, WispUpstreamStream] = field(default_factory=dict)
    _stream_in_flight: dict[int, int] = field(default_factory=dict)
    _stream_rx_count: dict[int, int] = field(default_factory=dict)
    _outbound_queue: deque[tuple[int, bytes, bool]] = field(default_factory=deque)
    _outbound_bytes: int = 0
    _control_outbound_bytes: int = 0
    _stream_outbound_bytes: dict[int, int] = field(default_factory=dict)
    _outbound_cond: asyncio.Condition = field(default_factory=asyncio.Condition)
    inbound_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    handover_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    handover_pause: asyncio.Event = field(default_factory=asyncio.Event)
    writer_idle: asyncio.Event = field(default_factory=asyncio.Event)
    _client_fence_events: dict[int, asyncio.Event] = field(default_factory=dict)
    _retired_events: dict[int, asyncio.Event] = field(default_factory=dict)
    _bg_close_tasks: set[asyncio.Task[None]] = field(default_factory=set)
    pending_handover: bool = False
    closed: bool = False
    handover_count: int = 0
    _writer_task: asyncio.Task[None] | None = None

    def __post_init__(self) -> None:
        self.handover_pause.set()
        self.writer_idle.set()

    def start_writer(self) -> None:
        # R2-M1: Idempotently start or restart outbound writer if previous task exited before handover swap.
        if not self.closed and (self._writer_task is None or self._writer_task.done()):
            self._writer_task = asyncio.get_running_loop().create_task(self._pump_outbound())

    def _schedule_bg_task(self, coro: Awaitable[None]) -> None:
        # R2-H3 / L9: Maintain strong references to background cleanup tasks until completion.
        task = asyncio.get_running_loop().create_task(coro)  # type: ignore[arg-type]
        self._bg_close_tasks.add(task)
        task.add_done_callback(self._bg_close_tasks.discard)

    def _get_client_fence_event(self, target_epoch: int) -> asyncio.Event:
        ev = self._client_fence_events.get(target_epoch)
        if ev is None:
            ev = asyncio.Event()
            self._client_fence_events[target_epoch] = ev
        return ev

    def signal_client_fence(self, target_epoch: int) -> None:
        """Marks that the client sent `handover_client_fence` on `old_ws` and finished sending on it."""
        self._get_client_fence_event(target_epoch).set()

    def _get_retired_event(self, ws: AsyncWebSocketServerConn) -> asyncio.Event:
        key = id(ws)
        ev = self._retired_events.get(key)
        if ev is None:
            ev = asyncio.Event()
            self._retired_events[key] = ev
        return ev

    def signal_ws_retired(self, ws: AsyncWebSocketServerConn) -> None:
        ev = self._retired_events.pop(id(ws), None)
        if ev is not None:
            ev.set()

    async def wait_ws_retired(self, ws: AsyncWebSocketServerConn, timeout: float) -> bool:
        if self.active_ws is not ws:
            return True
        ev = self._get_retired_event(ws)
        if self.active_ws is not ws:
            self._retired_events.pop(id(ws), None)
            return True
        try:
            await asyncio.wait_for(ev.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass
        finally:
            self._retired_events.pop(id(ws), None)
        return self.active_ws is not ws

    async def enqueue_outbound_async(
        self,
        packet: bytes,
        *,
        stream_id: int = 0,
        is_control: bool = False,
        timeout: float | None = None,
    ) -> bool:
        """Enqueues an outbound Wisp packet under strict byte-budget backpressure (zero silent popleft)."""
        if self.closed:
            return False
        eff_timeout = self.outbound_backpressure_timeout if timeout is None else timeout
        pkt_len = len(packet)
        close_ws_on_ctrl_overflow: AsyncWebSocketServerConn | None = None
        async with self._outbound_cond:
            if self.closed:
                return False
            if is_control:
                # R2-M2: Cap control packets strictly so slow readers spamming invalid CONNECT/DATA cannot OOM broker.
                if self._control_outbound_bytes + pkt_len > self.max_control_queue_bytes:
                    close_ws_on_ctrl_overflow = self.active_ws
                else:
                    self._control_outbound_bytes += pkt_len
            else:
                deadline = time.monotonic() + eff_timeout
                while (
                    not self.closed
                    and (
                        self._outbound_bytes + pkt_len > self.max_outbound_bytes
                        or (
                            stream_id > 0
                            and self._stream_outbound_bytes.get(stream_id, 0) + pkt_len > self.max_stream_queued_bytes
                        )
                    )
                ):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    try:
                        await asyncio.wait_for(self._outbound_cond.wait(), timeout=rem)
                    except asyncio.TimeoutError:
                        return False
                if self.closed:
                    return False
                self._outbound_bytes += pkt_len
                if stream_id > 0:
                    self._stream_outbound_bytes[stream_id] = self._stream_outbound_bytes.get(stream_id, 0) + pkt_len
            if close_ws_on_ctrl_overflow is None:
                self._outbound_queue.append((stream_id, packet, is_control))
                self._outbound_cond.notify_all()
                return True
        if not close_ws_on_ctrl_overflow.closed:
            self._schedule_bg_task(close_ws_on_ctrl_overflow.close(1008, "control queue overflow"))
        return False

    async def _pump_outbound(self) -> None:
        try:
            while not self.closed:
                await self.handover_pause.wait()
                if self.closed:
                    break
                async with self._outbound_cond:
                    while not self._outbound_queue and not self.closed:
                        await self._outbound_cond.wait()
                    if self.closed or not self._outbound_queue:
                        continue
                    if not self.handover_pause.is_set():
                        continue
                    stream_id, pkt, is_control = self._outbound_queue.popleft()
                    if is_control:
                        self._control_outbound_bytes = max(0, self._control_outbound_bytes - len(pkt))
                    else:
                        self._outbound_bytes = max(0, self._outbound_bytes - len(pkt))
                        if stream_id > 0:
                            cur_s = self._stream_outbound_bytes.get(stream_id, 0) - len(pkt)
                            if cur_s <= 0:
                                self._stream_outbound_bytes.pop(stream_id, None)
                            else:
                                self._stream_outbound_bytes[stream_id] = cur_s
                        self._outbound_cond.notify_all()

                ws = self.active_ws
                self.writer_idle.clear()
                try:
                    if ws.closed:
                        await self._requeue_front(stream_id, pkt, is_control)
                        if not self.closed and (self.active_ws is not ws or self.pending_handover):
                            # L-b: Mark writer idle before waiting/sleeping so execute_handover does not stall 2s!
                            self.writer_idle.set()
                            await self.handover_pause.wait()
                            await asyncio.sleep(0.01)
                            continue
                        # Active socket died outside handover — keep packet queued for any subsequent restart and exit.
                        break
                    await ws.send_binary(pkt)
                    if ws.closed:
                        await self._requeue_front(stream_id, pkt, is_control)
                        if not self.closed and (self.active_ws is not ws or self.pending_handover):
                            self.writer_idle.set()
                            await self.handover_pause.wait()
                            await asyncio.sleep(0.01)
                            continue
                        break
                    if self.on_activity is not None:
                        self.on_activity()
                except Exception:  # noqa: BLE001
                    await self._requeue_front(stream_id, pkt, is_control)
                    if not self.closed and (self.active_ws is not ws or self.pending_handover):
                        self.writer_idle.set()
                        await self.handover_pause.wait()
                        await asyncio.sleep(0.01)
                    else:
                        # Do not silently drop binary packets on a broken active socket (R1-H2 / R2-M1).
                        ws.closed = True
                        break
                finally:
                    self.writer_idle.set()
        except asyncio.CancelledError:
            return

    async def _requeue_front(self, stream_id: int, pkt: bytes, is_control: bool) -> None:
        async with self._outbound_cond:
            self._outbound_queue.appendleft((stream_id, pkt, is_control))
            if is_control:
                self._control_outbound_bytes += len(pkt)
            else:
                self._outbound_bytes += len(pkt)
                if stream_id > 0:
                    self._stream_outbound_bytes[stream_id] = self._stream_outbound_bytes.get(stream_id, 0) + len(pkt)
            self._outbound_cond.notify_all()

    async def _on_stream_data(self, stream_id: int, chunk: bytes) -> bool:
        if self.closed or not chunk:
            return not self.closed
        # Split oversized upstream payloads so every Wisp DATA packet fits strictly inside MAX_FRAME_BYTES (R1-H2).
        offset = 0
        total = len(chunk)
        while offset < total:
            part = chunk[offset : offset + MAX_WISP_DATA_CHUNK_BYTES]
            ok = await self.enqueue_outbound_async(
                encode_wisp_data(stream_id, part),
                stream_id=stream_id,
                is_control=False,
            )
            if not ok:
                # Close ONLY the overflowing/throttled stream cleanly instead of popleft() corruption!
                upstream = self.streams.pop(stream_id, None)
                self._stream_in_flight.pop(stream_id, None)
                self._stream_rx_count.pop(stream_id, None)
                if upstream is not None:
                    self._schedule_bg_task(upstream.close())
                if not self.closed:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_THROTTLED),
                        stream_id=stream_id,
                        is_control=True,
                    )
                return False
            offset += len(part)
        return True

    async def _on_stream_closed(self, stream_id: int, reason: int) -> None:
        self.streams.pop(stream_id, None)
        self._stream_in_flight.pop(stream_id, None)
        self._stream_rx_count.pop(stream_id, None)
        if not self.closed:
            await self.enqueue_outbound_async(
                encode_wisp_close(stream_id, reason),
                stream_id=stream_id,
                is_control=True,
            )

    def _compute_continue_window(self, stream_id: int, upstream: WispUpstreamStream | None) -> int:
        """R4-M1 / L1: Bounds advertised CONTINUE credits to BOTH packet window and free queue bytes."""
        in_flight = self._stream_in_flight.get(stream_id, 0)
        pkt_room = max(0, WISP_INITIAL_BUFFER - in_flight)
        free_b = upstream.free_input_bytes() if upstream is not None else None
        if free_b is not None:
            pkt_room = min(pkt_room, free_b // WISP_EXPECTED_PACKET_BYTES)
        if in_flight == 0:
            return max(1, pkt_room)
        return pkt_room

    async def _on_stream_consumed(
        self,
        stream_id: int,
        count: int,
        upstream: WispUpstreamStream | None = None,
    ) -> None:
        """R3-M1 / R4-M1 / L3: Refills Wisp CONTINUE credits strictly after inbound packets are consumed."""
        if self.closed or count <= 0:
            return
        active = self.streams.get(stream_id)
        if active is None or (upstream is not None and active is not upstream):
            return
        in_flight = max(0, self._stream_in_flight.get(stream_id, 0) - count)
        self._stream_in_flight[stream_id] = in_flight
        rx_count = self._stream_rx_count.get(stream_id, 0) + count
        # R5-M1: Also flush CONTINUE when in_flight reaches 0 so byte-bound small refills (< 32) never stall.
        if rx_count >= WISP_CONTINUE_REFILL_THRESHOLD or (rx_count > 0 and in_flight == 0):
            remaining = self._compute_continue_window(stream_id, active)
            if remaining > 0:
                self._stream_rx_count[stream_id] = 0
                await self.enqueue_outbound_async(
                    encode_wisp_continue(stream_id, remaining),
                    stream_id=stream_id,
                    is_control=True,
                )
            else:
                self._stream_rx_count[stream_id] = rx_count
        else:
            self._stream_rx_count[stream_id] = rx_count

    async def handle_wisp_frame(self, raw: bytes, *, source_ws: AsyncWebSocketServerConn | None = None) -> None:
        """Processes one client-to-broker Wisp v1 binary packet strictly serialized under `inbound_lock`."""
        async with self.inbound_lock:
            if self.closed:
                return
            if source_ws is not None and self.active_ws is not source_ws:
                return
            try:
                pkt_type, stream_id, payload = decode_wisp_packet(raw)
            except WispProtocolError:
                return

            if pkt_type == WISP_PKT_CONNECT:
                if stream_id == 0:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(0, WISP_CLOSE_INVALID_INFO), is_control=True
                    )
                    return
                if stream_id in self.streams:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_INVALID_INFO),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return
                if len(self.streams) >= MAX_WISP_STREAMS_PER_SESSION:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_THROTTLED),
                        stream_id=stream_id,
                        is_control=True,
                    )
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
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_INVALID_INFO),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return
                except WispDestinationBlockedError as exc:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, exc.close_code),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return

                try:
                    upstream = await self.stream_factory(
                        channel,
                        stream_id,
                        self._on_stream_data,
                        self._on_stream_closed,
                    )
                except Exception:  # noqa: BLE001
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_UNREACHABLE),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return

                # L4: Never leak an upstream created concurrently with mux teardown.
                if self.closed:
                    await upstream.close()
                    return

                self.streams[stream_id] = upstream
                self._stream_in_flight[stream_id] = 0
                self._stream_rx_count[stream_id] = 0
                upstream.set_on_consumed(self._on_stream_consumed)
                await self.enqueue_outbound_async(
                    encode_wisp_continue(stream_id, WISP_INITIAL_BUFFER),
                    stream_id=stream_id,
                    is_control=True,
                )
                return

            if pkt_type == WISP_PKT_DATA:
                upstream = self.streams.get(stream_id)
                if upstream is None:
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_UNEXPECTED),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return
                self._stream_in_flight[stream_id] = self._stream_in_flight.get(stream_id, 0) + 1
                try:
                    await upstream.write(payload)
                except Exception:  # noqa: BLE001
                    self.streams.pop(stream_id, None)
                    self._stream_in_flight.pop(stream_id, None)
                    self._stream_rx_count.pop(stream_id, None)
                    await upstream.close()
                    await self.enqueue_outbound_async(
                        encode_wisp_close(stream_id, WISP_CLOSE_UNEXPECTED),
                        stream_id=stream_id,
                        is_control=True,
                    )
                    return

                # R3-M1: Streams with async stdin queues report consumption via _on_stream_consumed;
                # synchronous streams (e.g. local 9p) consume immediately during write().
                if not upstream.self_reports_consumption:
                    await self._on_stream_consumed(stream_id, 1, upstream)
                return

            if pkt_type == WISP_PKT_CLOSE:
                if stream_id == 0:
                    await self.close_all()
                    return
                upstream = self.streams.pop(stream_id, None)
                self._stream_in_flight.pop(stream_id, None)
                self._stream_rx_count.pop(stream_id, None)
                if upstream is not None:
                    await upstream.close()
                return

            if pkt_type == WISP_PKT_CONTINUE:
                return

    async def close_all(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.pending_handover = False
        self.handover_pause.set()
        for ev in self._client_fence_events.values():
            ev.set()
        self._client_fence_events.clear()
        for ev in self._retired_events.values():
            ev.set()
        self._retired_events.clear()
        async with self._outbound_cond:
            self._outbound_queue.clear()
            self._outbound_bytes = 0
            self._control_outbound_bytes = 0
            self._stream_outbound_bytes.clear()
            self._outbound_cond.notify_all()
        if self._writer_task is not None:
            self._writer_task.cancel()
            try:
                await self._writer_task
            except BaseException:
                pass
            self._writer_task = None
        streams = list(self.streams.values())
        self.streams.clear()
        self._stream_in_flight.clear()
        self._stream_rx_count.clear()
        if streams:
            await asyncio.gather(*(s.close() for s in streams), return_exceptions=True)
        bg_tasks = list(self._bg_close_tasks)
        self._bg_close_tasks.clear()
        if bg_tasks:
            await asyncio.gather(*bg_tasks, return_exceptions=True)


class WispMuxManager:
    """Manages active per-session Wisp multiplexers and bidirectional-fenced dual-socket HANDOVER."""

    def __init__(
        self,
        *,
        allowed_destinations: Mapping[tuple[str, int], str] | None = None,
        max_outbound_bytes: int = MAX_WISP_OUTBOUND_BYTES,
    ) -> None:
        self._allowed = DEFAULT_ALLOWED_DESTINATIONS if allowed_destinations is None else dict(allowed_destinations)
        self._max_outbound_bytes = max_outbound_bytes
        self._by_conn_id: dict[str, WispMuxSession] = {}
        self._by_session_id: dict[str, set[WispMuxSession]] = {}
        self._lock = asyncio.Lock()

    def count_for_session(self, session_id: str) -> int:
        return len(self._by_session_id.get(session_id) or ())

    def has_active_for_session(self, session_id: str) -> bool:
        return bool(self._by_session_id.get(session_id))

    async def create_session(
        self,
        *,
        session_id: str,
        owner_sub_hash: str,
        epoch: int,
        ws: AsyncWebSocketServerConn,
        stream_factory: StreamFactory,
        on_activity: Callable[[], None] | None = None,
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
            max_outbound_bytes=self._max_outbound_bytes,
            on_activity=on_activity,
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

    async def reserve_handover(
        self,
        *,
        prev_conn_id: str,
        session_id: str,
        owner_sub_hash: str,
        new_epoch: int,
    ) -> tuple[WispMuxSession | None, str]:
        """L1: Atomically reserves the single allowed pending handover slot for `prev_conn_id`."""
        async with self._lock:
            mux = self._by_conn_id.get(prev_conn_id)
            if mux is None or mux.closed:
                return None, "not_found"
            if mux.session_id != session_id or mux.owner_sub_hash != owner_sub_hash:
                return None, "not_found"
            if new_epoch <= mux.epoch:
                return None, "not_found"
            if mux.pending_handover:
                return None, "conflict"
            mux.pending_handover = True
            return mux, "ok"

    async def release_handover_reservation(self, mux: WispMuxSession) -> None:
        async with self._lock:
            mux.pending_handover = False

    async def execute_handover(
        self,
        mux: WispMuxSession,
        *,
        prev_conn_id: str,
        new_epoch: int,
        new_ws: AsyncWebSocketServerConn,
        wait_client_fence: bool = False,
    ) -> tuple[str, list[int], AsyncWebSocketServerConn]:
        """Atomically migrates all open Wisp streams from `old_ws` onto `new_ws` with fail-closed bidirectional fencing."""
        new_conn_id = f"wconn-{secrets.token_hex(8)}"
        swapped = False
        async with mux.handover_lock:
            try:
                # L5: Re-check liveness and conn_id under manager lock before draining.
                async with self._lock:
                    if mux.closed or mux.conn_id != prev_conn_id or new_epoch <= mux.epoch:
                        raise PermissionError("handover target is no longer active or epoch is stale")

                # 1. R1-H1 / R2-H2 Client -> Server fence: fail closed on timeout and remove stale epoch event.
                if wait_client_fence:
                    fence_ev = mux._get_client_fence_event(new_epoch)
                    try:
                        await asyncio.wait_for(fence_ev.wait(), timeout=HANDOVER_CLIENT_FENCE_TIMEOUT_SECONDS)
                    except asyncio.TimeoutError as exc:
                        raise PermissionError("client handover fence timed out") from exc
                    finally:
                        mux._client_fence_events.pop(new_epoch, None)
                    if mux.closed:
                        raise PermissionError("handover target closed while awaiting client fence")

                # 2. R2-M3: Bound inbound_lock acquisition so stalled upstream writes cannot hang handover indefinitely.
                try:
                    await asyncio.wait_for(
                        mux.inbound_lock.acquire(), timeout=HANDOVER_INBOUND_LOCK_TIMEOUT_SECONDS
                    )
                except asyncio.TimeoutError as exc:
                    raise PermissionError("inbound stream busy; handover timed out") from exc

                try:
                    mux.handover_pause.clear()
                    try:
                        try:
                            await asyncio.wait_for(mux.writer_idle.wait(), timeout=2.0)
                        except asyncio.TimeoutError as exc:
                            raise PermissionError("outbound writer busy; handover timed out") from exc

                        old_ws = mux.active_ws

                        # 3. R2-H2 Server -> Client fence: fail closed before swap if fenced handover cannot emit server fence!
                        if wait_client_fence:
                            if old_ws.closed:
                                raise PermissionError("previous websocket closed before server handover fence")
                            try:
                                await asyncio.wait_for(
                                    old_ws.send_text(
                                        json.dumps(
                                            {
                                                "type": "handover_server_fence",
                                                "conn_id": prev_conn_id,
                                                "next_epoch": new_epoch,
                                            }
                                        )
                                    ),
                                    timeout=2.0,
                                )
                            except Exception as exc:  # noqa: BLE001
                                raise PermissionError(f"failed to send server handover fence: {exc}") from exc
                            # L-a: send_frame swallows ConnectionError and sets closed=True; verify delivery!
                            if old_ws.closed:
                                raise PermissionError("server handover fence not delivered; previous websocket closed")
                        elif not old_ws.closed:
                            try:
                                await asyncio.wait_for(
                                    old_ws.send_text(
                                        json.dumps(
                                            {
                                                "type": "handover_server_fence",
                                                "conn_id": prev_conn_id,
                                                "next_epoch": new_epoch,
                                            }
                                        )
                                    ),
                                    timeout=2.0,
                                )
                            except Exception:  # noqa: BLE001
                                pass

                        # 4. L5: Atomically swap active_ws, conn_id, epoch, and lookup map under self._lock.
                        async with self._lock:
                            if mux.closed or mux.conn_id != prev_conn_id:
                                raise PermissionError("handover target closed during swap")
                            mux.active_ws = new_ws
                            mux.conn_id = new_conn_id
                            mux.epoch = new_epoch
                            mux.handover_count += 1
                            migrated_ids = sorted(mux.streams.keys())
                            self._by_conn_id.pop(prev_conn_id, None)
                            self._by_conn_id[new_conn_id] = mux
                        swapped = True

                        # 5. Send handover_ack + Wisp CONTINUE credits on new_ws BEFORE resuming outbound drain.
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
                            # L1: Advertise remaining window on handover rather than blindly resetting to WISP_INITIAL_BUFFER.
                            rem_win = max(1, mux._compute_continue_window(sid, mux.streams.get(sid)))
                            await new_ws.send_binary(encode_wisp_continue(sid, rem_win))

                        # 6. R2-M1: Ensure outbound writer is running on new_ws and wake old_ws reader.
                        mux.signal_ws_retired(old_ws)
                        mux.start_writer()
                    finally:
                        # R2-H2: Always restore handover_pause even when handover fails before swap!
                        mux.handover_pause.set()
                        async with mux._outbound_cond:
                            mux._outbound_cond.notify_all()
                finally:
                    mux.inbound_lock.release()
            finally:
                if not swapped and not mux.closed:
                    mux._client_fence_events.pop(new_epoch, None)
                    # Wake any old_ws waiting on wait_ws_retired so it sees retired==False and resumes reading!
                    mux.signal_ws_retired(mux.active_ws)

        # 7. Cleanly retire old_ws outside locks without touching any upstream stream.
        try:
            await old_ws.close(WS_CLOSE_HANDOVER_COMPLETE, "handover complete")
        except Exception:  # noqa: BLE001
            pass
        return new_conn_id, migrated_ids, old_ws

    async def release_if_active(self, mux: WispMuxSession, ws: AsyncWebSocketServerConn) -> None:
        """Tears down `mux` ONLY if `ws` is still its active WebSocket (no-op after handover)."""
        should_close = False
        async with mux.handover_lock:
            async with self._lock:
                if mux.active_ws is ws:
                    should_close = True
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


TabGatewayRelayFn = Callable[
    [str, Mapping[str, str], bytes, Callable[[bytes], Awaitable[bool]]],
    Awaitable[None],
]


class LockedTabGatewayWispStream(WispUpstreamStream):
    """Broker-locked Wisp `gateway:8443` stream for `codexMode: tab` (WS-UX-4d, #185).

    Parses one HTTP/1.1 POST request sent over the virtual Wisp stream, validates the short-lived
    `Authorization: Bearer ngt1...` token against `verify_tab_token`, strips `Authorization` and
    every client credential/identity header, and relays the clean request strictly to the caller's
    own session pod's SPIFFE mTLS gateway forwarder.
    """

    MAX_HEADER_BYTES = 32768
    MAX_BODY_BYTES = 10 * 1024 * 1024

    def __init__(
        self,
        stream_id: int,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
        *,
        verify_tab_token: Callable[[str], None],
        relay_fn: TabGatewayRelayFn,
        allowed_paths: frozenset[str] | None = None,
    ) -> None:
        self._stream_id = stream_id
        self._on_data = on_data
        self._on_close = on_close
        self._verify_tab_token = verify_tab_token
        self._relay_fn = relay_fn
        self._allowed_paths = allowed_paths
        self._buf = bytearray()
        self._dispatched = False
        self._closed = False
        self._task: asyncio.Task[None] | None = None

    @staticmethod
    def _is_safe_ascii_token(val: str) -> bool:
        return bool(val) and val.isascii() and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in val)

    async def _reply_json_and_close(self, status: int, reason: str, message: str) -> None:
        if self._closed:
            return
        body = json.dumps({"error": message}, separators=(",", ":")).encode("utf-8")
        raw = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        await self._on_data(self._stream_id, raw)
        self._closed = True
        await self._on_close(self._stream_id, WISP_CLOSE_VOLUNTARY)

    async def write(self, data: bytes) -> None:
        if self._closed or self._dispatched or not data:
            return
        self._buf.extend(data)
        head_end = self._buf.find(b"\r\n\r\n")
        if head_end < 0:
            if len(self._buf) > self.MAX_HEADER_BYTES:
                await self._reply_json_and_close(431, "Request Header Fields Too Large", "headers too large")
            return
        if head_end > self.MAX_HEADER_BYTES:
            await self._reply_json_and_close(431, "Request Header Fields Too Large", "headers too large")
            return

        head_lines = bytes(self._buf[:head_end]).decode("iso-8859-1").split("\r\n")
        if not head_lines:
            await self._reply_json_and_close(400, "Bad Request", "malformed HTTP request")
            return
        req_parts = head_lines[0].split(" ")
        if len(req_parts) != 3 or not req_parts[2].startswith("HTTP/1."):
            await self._reply_json_and_close(400, "Bad Request", "malformed HTTP request line")
            return
        method, raw_target = req_parts[0].upper(), req_parts[1]
        if not self._is_safe_ascii_token(raw_target):
            await self._reply_json_and_close(400, "Bad Request", "invalid or non-ASCII request target")
            return
        headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" not in line:
                await self._reply_json_and_close(400, "Bad Request", "malformed HTTP header")
                return
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            val = v.strip()
            if not self._is_safe_ascii_token(kl) or (val and not self._is_safe_ascii_token(val)):
                await self._reply_json_and_close(400, "Bad Request", "invalid or non-ASCII HTTP header")
                return
            if kl == "transfer-encoding":
                await self._reply_json_and_close(400, "Bad Request", "Transfer-Encoding refused on tab gateway stream")
                return
            if kl in {"content-length", "authorization", "x-api-key", "host"} and kl in headers:
                await self._reply_json_and_close(400, "Bad Request", f"duplicate header {kl} refused")
                return
            headers[kl] = val

        raw_cl = headers.get("content-length", "0")
        if not (raw_cl.isascii() and raw_cl.isdigit()):
            await self._reply_json_and_close(400, "Bad Request", "invalid Content-Length")
            return
        cl = int(raw_cl)
        if cl < 0 or cl > self.MAX_BODY_BYTES:
            await self._reply_json_and_close(413, "Payload Too Large", "request body exceeds size limit")
            return

        body_start = head_end + 4
        if len(self._buf) < body_start + cl:
            return
        body = bytes(self._buf[body_start : body_start + cl])
        self._buf.clear()
        self._dispatched = True
        self._task = asyncio.get_running_loop().create_task(self._dispatch(method, raw_target, headers, body))

    async def _dispatch(self, method: str, raw_target: str, headers: dict[str, str], body: bytes) -> None:
        if method != "POST":
            await self._reply_json_and_close(405, "Method Not Allowed", "only POST is permitted on gateway:8443")
            return
        if "?" in raw_target or "#" in raw_target or "\\" in raw_target or "%" in raw_target or ".." in raw_target:
            await self._reply_json_and_close(403, "Forbidden", "gateway path must not contain query/traversal")
            return
        if self._allowed_paths is not None and raw_target not in self._allowed_paths:
            status = 403 if raw_target.startswith("/v1/hosted/") else 404
            reason = "Forbidden" if status == 403 else "Not Found"
            await self._reply_json_and_close(status, reason, f"gateway path {raw_target!r} is not permitted")
            return
        raw_auth = headers.get("authorization", "")
        if not raw_auth.lower().startswith("bearer "):
            await self._reply_json_and_close(401, "Unauthorized", "missing Bearer tab gateway token")
            return
        token = raw_auth[7:].strip()
        try:
            self._verify_tab_token(token)
        except Exception as exc:  # noqa: BLE001
            await self._reply_json_and_close(401, "Unauthorized", f"tab gateway token refused: {exc}")
            return

        # Unconditionally strip Authorization and sensitive headers before forwarding to pod SPIFFE sidecar.
        clean_headers = {
            k: v
            for k, v in headers.items()
            if k in {"content-type", "accept", "x-request-id", "traceparent", "tracestate"}
        }

        emitted_any = False

        async def _emit(chunk: bytes) -> bool:
            nonlocal emitted_any
            if self._closed or not chunk:
                return not self._closed
            emitted_any = True
            return await self._on_data(self._stream_id, chunk)

        try:
            await self._relay_fn(raw_target, clean_headers, body, _emit)
        except asyncio.CancelledError:
            return
        except Exception as exc:  # noqa: BLE001
            if not self._closed and not emitted_any:
                await self._reply_json_and_close(502, "Bad Gateway", f"tab gateway relay failed: {type(exc).__name__}")
                return
        finally:
            if not self._closed:
                self._closed = True
                await self._on_close(self._stream_id, WISP_CLOSE_VOLUNTARY)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except BaseException:
                pass


def build_local_stream_factory(
    work_root: Path,
    slot_id: str,
    *,
    home_dir: Path | None = None,
    tmp_dir: Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    gateway_stream_factory: Callable[[int, OnStreamDataAsync, OnStreamCloseAsync], Awaitable[WispUpstreamStream]]
    | None = None,
) -> StreamFactory:
    """Builds a local in-process stream factory for `exec` (`pod:7682`), `9p` (`pod:5640`), and opt-in `gateway:8443`."""

    async def _factory(
        channel: str,
        stream_id: int,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
    ) -> WispUpstreamStream:
        if channel == "exec":
            return _LocalExecWispStream(
                stream_id,
                work_root,
                slot_id,
                home_dir,
                tmp_dir,
                on_data,
                on_close,
                extra_env=extra_env,
            )
        if channel == "9p":
            return _LocalNinePWispStream(stream_id, work_root, on_data, on_close)
        if channel == "gateway" and gateway_stream_factory is not None:
            return await gateway_stream_factory(stream_id, on_data, on_close)
        raise WispDestinationBlockedError(f"unsupported local Wisp channel {channel!r}")

    return _factory


def build_agent_ws_stream_factory(
    open_agent_ws: Callable[[str], Awaitable[AsyncWebSocketClient]],
    *,
    gateway_stream_factory: Callable[[int, OnStreamDataAsync, OnStreamCloseAsync], Awaitable[WispUpstreamStream]]
    | None = None,
) -> StreamFactory:
    """Builds a Kubernetes pod stream factory connecting strictly to the caller's own `session_agent` (+ opt-in tab gateway)."""

    async def _factory(
        channel: str,
        stream_id: int,
        on_data: OnStreamDataAsync,
        on_close: OnStreamCloseAsync,
    ) -> WispUpstreamStream:
        if channel == "gateway" and gateway_stream_factory is not None:
            return await gateway_stream_factory(stream_id, on_data, on_close)
        if channel not in ("exec", "9p"):
            raise WispDestinationBlockedError(f"unsupported agent Wisp channel {channel!r}")
        ws_client = await open_agent_ws(channel)
        return _AgentWsWispStream(stream_id, ws_client, on_data, on_close, channel=channel)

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
    on_registered: Callable[[], None] | None = None,
) -> None:
    """Runs the full lifecycle of a single Wisp WebSocket (initial or pre-expiry HANDOVER).

    Arms an independent `loop.call_at` hard deadline timer (R1-M5) so even a blocked
    `handle_wisp_frame()` cannot extend any WebSocket past `max_ws_lifetime_seconds`.
    """
    loop = asyncio.get_running_loop()
    ws_deadline = loop.time() + float(max_ws_lifetime_seconds)
    handover_at = compute_handover_seconds(max_ws_lifetime_seconds)
    mux: WispMuxSession | None = None
    handover_target: WispMuxSession | None = None
    handover_swapped = False
    expired = False
    deadline_task: asyncio.Task[None] | None = None
    current_task = asyncio.current_task()

    async def _expire_ws() -> None:
        nonlocal expired
        if expired:
            return
        if mux is not None and mux.active_ws is not ws:
            return
        expired = True
        if not ws.closed:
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
        if mux is not None:
            await manager.release_if_active(mux, ws)
        # L-e: Never self-cancel when _expire_ws() is awaited directly inside serve_wisp_connection().
        if current_task is not None and current_task is not asyncio.current_task() and not current_task.done():
            current_task.cancel()

    def _on_hard_deadline() -> None:
        nonlocal deadline_task
        if mux is not None and mux.active_ws is not ws:
            return
        # L6: Always fire hard deadline (and cancel blocked serve task) even if ws.closed is already True.
        if deadline_task is None:
            deadline_task = loop.create_task(_expire_ws())

    # R1-M5: Independent hard deadline timer fires regardless of reader or handle_wisp_frame state.
    deadline_handle = loop.call_at(ws_deadline, _on_hard_deadline)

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
            handover_target = target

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

            handover_wait = min(10.0, max(0.1, ws_deadline - loop.time()))
            try:
                first_msg = await asyncio.wait_for(ws.recv(), timeout=handover_wait)
            except asyncio.TimeoutError:
                await ws.close(4408, "handover frame timeout")
                return

            ho_prev = ""
            ho_epoch = -1
            wait_client_fence = False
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
                    wait_client_fence = bool(meta.get("client_fence", False))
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
                wait_client_fence = bool(meta.get("client_fence", False))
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
                    wait_client_fence=wait_client_fence,
                )
            except PermissionError as exc:
                await ws.close(4403, str(exc))
                return
            handover_swapped = True
            mux = target
            if on_registered is not None:
                on_registered()
        else:
            mux = await manager.create_session(
                session_id=session_id,
                owner_sub_hash=owner_sub_hash,
                epoch=epoch,
                ws=ws,
                stream_factory=stream_factory,
                on_activity=on_activity,
            )
            if on_registered is not None:
                on_registered()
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

        while not ws.closed:
            remaining = ws_deadline - loop.time()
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
                await mux.handle_wisp_frame(msg.payload, source_ws=ws)
            elif msg.opcode == OP_TEXT:
                try:
                    ctrl = json.loads(msg.text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ctrl, dict):
                    continue
                ctype = ctrl.get("type")
                if ctype == "ping":
                    await ws.send_text(json.dumps({"type": "pong", "epoch": mux.epoch}))
                elif ctype == "handover_client_fence":
                    # R1-H1 / R2-H2: Client finished sending all pre-handover frames on this old_ws.
                    try:
                        next_ep = int(ctrl.get("epoch", mux.epoch + 1))
                    except (TypeError, ValueError):
                        next_ep = mux.epoch + 1
                    mux.signal_client_fence(next_ep)
                    # Wait for execute_handover to atomically swap active_ws; if handover fails, KEEP reading!
                    rem_wait = min(
                        HANDOVER_CLIENT_FENCE_TIMEOUT_SECONDS + 3.0,
                        max(0.1, ws_deadline - loop.time()),
                    )
                    retired = await mux.wait_ws_retired(ws, timeout=rem_wait)
                    if retired:
                        break
                    mux._client_fence_events.pop(next_ep, None)
                    continue
    except (WebSocketClosed, WebSocketError, asyncio.CancelledError):
        pass
    finally:
        deadline_handle.cancel()
        if deadline_task is not None and not deadline_task.done():
            try:
                await asyncio.wait_for(deadline_task, timeout=ws_close_timeout + 1.0)
            except Exception:  # noqa: BLE001
                pass
        if handover_target is not None and not handover_swapped and not handover_target.closed:
            handover_target._client_fence_events.pop(epoch, None)
            handover_target.signal_ws_retired(handover_target.active_ws)
        if mux is not None:
            await manager.release_if_active(mux, ws)
        if not ws.closed:
            await ws.close(1000, "")
