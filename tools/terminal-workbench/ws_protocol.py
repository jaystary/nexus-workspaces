# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Minimal, strict RFC 6455 WebSocket server (asyncio) and client (blocking socket) in stdlib."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import struct
from typing import Mapping
from urllib.parse import unquote, urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

MAX_FRAME_BYTES = 1024 * 1024  # 1 MiB DoS cap per frame/message
MAX_CONTROL_BYTES = 125
WS_DRAIN_TIMEOUT_SECONDS = 10.0
WS_CLOSE_TIMEOUT_SECONDS = 2.0
RESERVED_CLOSE_CODES: frozenset[int] = frozenset({1004, 1005, 1006, 1015})


def _abort_transport(writer: asyncio.StreamWriter) -> None:
    """Force-aborts a stalled asyncio StreamWriter transport without waiting for peer ACK."""
    transport = getattr(writer, "transport", None)
    if transport is not None and hasattr(transport, "abort"):
        try:
            transport.abort()
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        writer.close()
    except Exception:  # noqa: BLE001
        pass


def sanitize_close_code(code: int) -> int:
    """Returns a wire-valid RFC 6455 close code (never echoing reserved 1004/1005/1006/1015)."""
    if code < 1000 or code >= 5000 or code in RESERVED_CLOSE_CODES:
        return 1000
    return code


class WebSocketError(Exception):
    """Raised on RFC 6455 framing or protocol violations."""

    def __init__(self, message: str, close_code: int = 1002) -> None:
        super().__init__(message)
        self.close_code = close_code


class WebSocketClosed(Exception):
    """Raised when a WebSocket connection closes cleanly or abruptly."""

    def __init__(self, code: int = 1000, reason: str = "") -> None:
        super().__init__(f"WebSocket closed ({code}): {reason}")
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class WSMessage:
    opcode: int
    payload: bytes

    @property
    def text(self) -> str:
        return self.payload.decode("utf-8", errors="replace")


def compute_accept_key(sec_websocket_key: str) -> str:
    """Computes RFC 6455 Sec-WebSocket-Accept header value."""
    digest = hashlib.sha1((sec_websocket_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def validate_ws_upgrade_headers(headers: Mapping[str, str]) -> str:
    """Validates incoming RFC 6455 upgrade headers and returns Sec-WebSocket-Key."""
    lower = {k.lower(): v for k, v in headers.items()}
    if lower.get("upgrade", "").strip().lower() != "websocket":
        raise WebSocketError("missing or invalid Upgrade: websocket header")
    conn_tokens = {tok.strip().lower() for tok in lower.get("connection", "").split(",")}
    if "upgrade" not in conn_tokens:
        raise WebSocketError("missing Connection: Upgrade token")
    if lower.get("sec-websocket-version", "").strip() != "13":
        raise WebSocketError("unsupported Sec-WebSocket-Version (expected 13)")
    ws_key = lower.get("sec-websocket-key", "").strip()
    if not ws_key:
        raise WebSocketError("missing Sec-WebSocket-Key")
    try:
        decoded = base64.b64decode(ws_key, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise WebSocketError("invalid base64 Sec-WebSocket-Key") from exc
    if len(decoded) != 16:
        raise WebSocketError("Sec-WebSocket-Key must decode to 16 bytes")
    return ws_key


def apply_mask(data: bytes, mask_key: bytes) -> bytes:
    """Applies RFC 6455 4-byte XOR mask efficiently using big-integer XOR for bulk chunks."""
    n = len(data)
    if n == 0:
        return b""
    if n <= 32:
        return bytes(b ^ mask_key[i & 3] for i, b in enumerate(data))
    full_reps, rem = divmod(n, 4)
    repeated = mask_key * full_reps + mask_key[:rem]
    xored = int.from_bytes(data, "big") ^ int.from_bytes(repeated, "big")
    return xored.to_bytes(n, "big")


def encode_frame(opcode: int, payload: bytes, *, masked: bool = False) -> bytes:
    """Encodes a single RFC 6455 WebSocket frame."""
    if opcode >= 0x8 and len(payload) > MAX_CONTROL_BYTES:
        raise WebSocketError("control frame payload exceeds 125 bytes")
    if len(payload) > MAX_FRAME_BYTES:
        raise WebSocketError("frame payload exceeds max limit", close_code=1009)
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if masked:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        header.extend(apply_mask(payload, mask_key))
    else:
        header.extend(payload)
    return bytes(header)


class AsyncWebSocketServerConn:
    """Server-side RFC 6455 WebSocket connection over asyncio StreamReader/StreamWriter."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        drain_timeout: float = WS_DRAIN_TIMEOUT_SECONDS,
        close_timeout: float = WS_CLOSE_TIMEOUT_SECONDS,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._write_lock = asyncio.Lock()
        self._drain_timeout = drain_timeout
        self._close_timeout = close_timeout
        self.closed = False

    async def send_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed:
            return
        raw = encode_frame(opcode, payload, masked=False)
        acquired = False
        try:
            await asyncio.wait_for(self._write_lock.acquire(), timeout=self._drain_timeout)
            acquired = True
            if self.closed:
                return
            self._writer.write(raw)
            await asyncio.wait_for(self._writer.drain(), timeout=self._drain_timeout)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            self.closed = True
            _abort_transport(self._writer)
        finally:
            if acquired:
                self._write_lock.release()

    async def send_text(self, text: str) -> None:
        await self.send_frame(OP_TEXT, text.encode("utf-8"))

    async def send_binary(self, data: bytes) -> None:
        await self.send_frame(OP_BINARY, data)

    async def send_pong(self, payload: bytes = b"") -> None:
        await self.send_frame(OP_PONG, payload[:MAX_CONTROL_BYTES])

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            _abort_transport(self._writer)
            return
        self.closed = True
        safe_code = sanitize_close_code(code)
        body = struct.pack("!H", safe_code) + reason.encode("utf-8")[:120]
        raw = encode_frame(OP_CLOSE, body, masked=False)
        acquired = False
        try:
            await asyncio.wait_for(self._write_lock.acquire(), timeout=self._close_timeout)
            acquired = True
            self._writer.write(raw)
            await asyncio.wait_for(self._writer.drain(), timeout=self._close_timeout)
            self._writer.close()
            await asyncio.wait_for(self._writer.wait_closed(), timeout=self._close_timeout)
        except Exception:  # noqa: BLE001
            _abort_transport(self._writer)
        finally:
            if acquired:
                self._write_lock.release()

    async def _read_single_frame(self) -> tuple[bool, int, bytes]:
        try:
            hdr = await self._reader.readexactly(2)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF") from exc

        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        rsv = b0 & 0x70
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F

        if rsv != 0:
            raise WebSocketError("non-zero RSV bits without negotiated extension")
        if not masked:
            raise WebSocketError("RFC 6455 requires client-to-server frames to be masked")
        if opcode >= 0x8 and not fin:
            raise WebSocketError("control frames MUST NOT be fragmented")

        try:
            if length == 126:
                (length,) = struct.unpack("!H", await self._reader.readexactly(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", await self._reader.readexactly(8))
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF in length") from exc

        if opcode >= 0x8 and length > MAX_CONTROL_BYTES:
            raise WebSocketError("control frame exceeds 125 bytes")
        if length > MAX_FRAME_BYTES:
            raise WebSocketError("frame payload exceeds 1 MiB limit", close_code=1009)

        try:
            mask_key = await self._reader.readexactly(4)
            payload = await self._reader.readexactly(length) if length else b""
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF in payload") from exc

        return fin, opcode, apply_mask(payload, mask_key)

    async def recv(self) -> WSMessage:
        """Receives the next complete data message (text or binary), auto-handling Ping/Pong/Close."""
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_total = 0

        while True:
            fin, opcode, payload = await self._read_single_frame()

            if opcode == OP_PING:
                await self.send_pong(payload)
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                code = 1000
                reason = ""
                if len(payload) >= 2:
                    (code,) = struct.unpack("!H", payload[:2])
                    reason = payload[2:].decode("utf-8", errors="replace")
                await self.close(code, "")
                raise WebSocketClosed(code, reason)

            if opcode in (OP_TEXT, OP_BINARY):
                if frag_opcode is not None:
                    raise WebSocketError("interleaved data frame while fragmented message open")
                if fin:
                    if opcode == OP_TEXT:
                        try:
                            payload.decode("utf-8")
                        except UnicodeDecodeError as exc:
                            raise WebSocketError("invalid UTF-8 in text frame", close_code=1007) from exc
                    return WSMessage(opcode=opcode, payload=payload)
                frag_opcode = opcode
                frag_chunks = [payload]
                frag_total = len(payload)
                continue

            if opcode == OP_CONT:
                if frag_opcode is None:
                    raise WebSocketError("unexpected continuation frame")
                frag_total += len(payload)
                if frag_total > MAX_FRAME_BYTES:
                    raise WebSocketError("fragmented message exceeds 1 MiB limit", close_code=1009)
                frag_chunks.append(payload)
                if fin:
                    combined = b"".join(frag_chunks)
                    op = frag_opcode
                    if op == OP_TEXT:
                        try:
                            combined.decode("utf-8")
                        except UnicodeDecodeError as exc:
                            raise WebSocketError("invalid UTF-8 in text message", close_code=1007) from exc
                    return WSMessage(opcode=op, payload=combined)
                continue

            raise WebSocketError(f"unsupported opcode 0x{opcode:x}")


class AsyncWebSocketClient:
    """Asyncio RFC 6455 WebSocket client (masked outgoing frames) for broker -> session_agent proxying."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        drain_timeout: float = WS_DRAIN_TIMEOUT_SECONDS,
        close_timeout: float = WS_CLOSE_TIMEOUT_SECONDS,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._write_lock = asyncio.Lock()
        self._drain_timeout = drain_timeout
        self._close_timeout = close_timeout
        self.closed = False

    @classmethod
    async def connect(
        cls,
        host: str,
        port: int,
        path: str,
        *,
        use_tls: bool = False,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        ca_file: str | None = None,
    ) -> "AsyncWebSocketClient":
        ssl_ctx: ssl.SSLContext | None = None
        if use_tls:
            ssl_ctx = ssl.create_default_context(cafile=ca_file)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=timeout,
        )
        try:
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            expected_accept = compute_accept_key(ws_key)
            default_port = 443 if use_tls else 80
            host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
            host_header = host_fmt if port == default_port else f"{host_fmt}:{port}"

            req_headers: dict[str, str] = {
                "Host": host_header,
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": ws_key,
                "Sec-WebSocket-Version": "13",
            }
            if headers:
                for k, v in headers.items():
                    if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                        raise WebSocketError("invalid CR/LF in client header")
                    req_headers[k] = v

            lines = [f"GET {path} HTTP/1.1"]
            for k, v in req_headers.items():
                lines.append(f"{k}: {v}")
            writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
            head_lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            if not head_lines or " 101 " not in head_lines[0]:
                status_line = head_lines[0] if head_lines else "<empty>"
                raise WebSocketError(f"upstream WebSocket upgrade refused: {status_line}")

            resp_headers: dict[str, str] = {}
            for line in head_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()
            if resp_headers.get("sec-websocket-accept", "") != expected_accept:
                raise WebSocketError("invalid upstream Sec-WebSocket-Accept")
            return cls(reader, writer)
        except Exception:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            raise

    async def send_frame(self, opcode: int, payload: bytes) -> None:
        if self.closed:
            return
        raw = encode_frame(opcode, payload, masked=True)
        acquired = False
        try:
            await asyncio.wait_for(self._write_lock.acquire(), timeout=self._drain_timeout)
            acquired = True
            if self.closed:
                return
            self._writer.write(raw)
            await asyncio.wait_for(self._writer.drain(), timeout=self._drain_timeout)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            self.closed = True
            _abort_transport(self._writer)
        finally:
            if acquired:
                self._write_lock.release()

    async def send_text(self, text: str) -> None:
        await self.send_frame(OP_TEXT, text.encode("utf-8"))

    async def send_binary(self, data: bytes) -> None:
        await self.send_frame(OP_BINARY, data)

    async def send_pong(self, payload: bytes = b"") -> None:
        await self.send_frame(OP_PONG, payload[:MAX_CONTROL_BYTES])

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            _abort_transport(self._writer)
            return
        self.closed = True
        safe_code = sanitize_close_code(code)
        body = struct.pack("!H", safe_code) + reason.encode("utf-8")[:120]
        raw = encode_frame(OP_CLOSE, body, masked=True)
        acquired = False
        try:
            await asyncio.wait_for(self._write_lock.acquire(), timeout=self._close_timeout)
            acquired = True
            self._writer.write(raw)
            await asyncio.wait_for(self._writer.drain(), timeout=self._close_timeout)
            self._writer.close()
            await asyncio.wait_for(self._writer.wait_closed(), timeout=self._close_timeout)
        except Exception:  # noqa: BLE001
            _abort_transport(self._writer)
        finally:
            if acquired:
                self._write_lock.release()

    async def _read_single_frame(self) -> tuple[bool, int, bytes]:
        try:
            hdr = await self._reader.readexactly(2)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF") from exc
        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if masked:
            raise WebSocketError("RFC 6455 forbids masked server-to-client frames")
        try:
            if length == 126:
                (length,) = struct.unpack("!H", await self._reader.readexactly(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", await self._reader.readexactly(8))
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF in length") from exc
        if length > MAX_FRAME_BYTES:
            raise WebSocketError("upstream frame exceeds 1 MiB limit", close_code=1009)
        try:
            payload = await self._reader.readexactly(length) if length else b""
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self.closed = True
            raise WebSocketClosed(1006, "EOF in payload") from exc
        return fin, opcode, payload

    async def recv(self) -> WSMessage:
        frag_opcode: int | None = None
        frag_chunks: list[bytes] = []
        frag_total = 0
        while True:
            fin, opcode, payload = await self._read_single_frame()
            if opcode == OP_PING:
                await self.send_pong(payload)
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                code = 1000
                reason = ""
                if len(payload) >= 2:
                    (code,) = struct.unpack("!H", payload[:2])
                    reason = payload[2:].decode("utf-8", errors="replace")
                await self.close(code, "")
                raise WebSocketClosed(code, reason)
            if opcode in (OP_TEXT, OP_BINARY):
                if fin:
                    return WSMessage(opcode=opcode, payload=payload)
                frag_opcode = opcode
                frag_chunks = [payload]
                frag_total = len(payload)
                continue
            if opcode == OP_CONT:
                if frag_opcode is None:
                    raise WebSocketError("unexpected continuation frame")
                frag_total += len(payload)
                if frag_total > MAX_FRAME_BYTES:
                    raise WebSocketError("fragmented upstream message exceeds limit", close_code=1009)
                frag_chunks.append(payload)
                if fin:
                    return WSMessage(opcode=frag_opcode, payload=b"".join(frag_chunks))
                continue
            raise WebSocketError(f"unsupported upstream opcode 0x{opcode:x}")


_SAFE_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HTTP_CONNECT_OK_RE = re.compile(r"^HTTP/1\.[01] 2[0-9]{2}(?: |$)")


def _validate_host_token(raw_host: str, *, label: str) -> str:
    """Validates a hostname (including trailing-dot FQDNs) or IP literal against control/injection chars."""
    if not isinstance(raw_host, str):
        raise ValueError(f"invalid {label}: must be a string")
    host = raw_host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in host):
        raise ValueError(f"invalid {label} {raw_host!r}: control or whitespace characters forbidden")
    if ":" in host:
        if "%" in host:
            raise ValueError(f"invalid IPv6 {label} {raw_host!r}: zone identifiers forbidden")
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 {label} {raw_host!r}") from exc
        return host
    core = host[:-1] if host.endswith(".") else host
    if not core or len(core) > 253:
        raise ValueError(f"invalid {label} {raw_host!r}")
    labels = core.split(".")
    if not all(_SAFE_HOSTNAME_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise ValueError(f"invalid {label} {raw_host!r}")
    return host


def _validate_port(port: int, *, label: str) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"invalid {label} port {port!r} (expected 1..65535)")
    return port


def _format_authority(host: str, port: int) -> str:
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{host_fmt}:{port}"


def parse_connect_to(raw: str) -> tuple[str, int]:
    """Parses `<host>:<port>` or `[<ipv6>]:<port>` for TCP override while rejecting malformed/unsafe input."""
    if not isinstance(raw, str):
        raise ValueError("connect_to must be a string")
    val = raw.strip()
    if not val or "://" in val or "/" in val or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in val):
        raise ValueError(f"invalid --connect-to target {raw!r} (expected <host>:<port>)")
    if val.startswith("["):
        end = val.find("]")
        if end < 2 or end + 2 >= len(val) or val[end + 1] != ":":
            raise ValueError(f"invalid IPv6 --connect-to target {raw!r} (expected [<ipv6>]:<port>)")
        host_part = val[1:end]
        port_part = val[end + 2 :]
    else:
        if val.count(":") != 1:
            raise ValueError(f"invalid --connect-to target {raw!r} (expected <host>:<port>)")
        host_part, port_part = val.split(":", 1)
    if not port_part.isascii() or not port_part.isdigit():
        raise ValueError(f"invalid --connect-to port {port_part!r}")
    host = _validate_host_token(host_part, label="--connect-to host")
    port = _validate_port(int(port_part), label="--connect-to")
    return host, port


def parse_http_proxy_url(raw: str) -> tuple[str, int, str | None]:
    """Parses and strictly validates an `http://<host>:<port>` HTTP CONNECT proxy URL."""
    if not isinstance(raw, str):
        raise ValueError("proxy URL must be a string")
    val = raw.strip()
    if not val or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in val):
        raise ValueError(f"invalid --proxy URL {raw!r}: whitespace or control characters forbidden")
    parsed = urlsplit(val)
    if parsed.scheme.lower() != "http":
        raise ValueError(f"unsupported --proxy scheme {parsed.scheme!r} (expected http://host:port)")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"invalid --proxy URL {raw!r}: path, query, and fragment are forbidden")
    if not parsed.hostname or parsed.port is None:
        raise ValueError(f"invalid --proxy URL {raw!r}: explicit host and port required (http://host:port)")
    proxy_host = _validate_host_token(parsed.hostname, label="--proxy host")
    proxy_port = _validate_port(int(parsed.port), label="--proxy")
    proxy_auth: str | None = None
    if parsed.username is not None or parsed.password is not None:
        user = unquote(parsed.username or "")
        pw = unquote(parsed.password or "")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in user + pw):
            raise ValueError("invalid control character in --proxy credentials")
        token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        proxy_auth = f"Basic {token}"
    return proxy_host, proxy_port, proxy_auth


def _open_http_connect_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    proxy_auth: str | None,
    timeout: float,
) -> socket.socket:
    """Establishes an HTTP/1.1 CONNECT tunnel through an HTTP proxy to `target_host:target_port`."""
    authority = _format_authority(target_host, target_port)
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        req_lines = [
            f"CONNECT {authority} HTTP/1.1",
            f"Host: {authority}",
            "Proxy-Connection: keep-alive",
        ]
        if proxy_auth is not None:
            if "\r" in proxy_auth or "\n" in proxy_auth:
                raise WebSocketError("invalid CR/LF in Proxy-Authorization header")
            req_lines.append(f"Proxy-Authorization: {proxy_auth}")
        sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii"))

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise WebSocketError("proxy closed connection during HTTP CONNECT handshake")
            buf.extend(chunk)
            if len(buf) > 32768:
                raise WebSocketError("proxy CONNECT response headers too large")
        sep = buf.index(b"\r\n\r\n")
        head_lines = bytes(buf[:sep]).decode("iso-8859-1").split("\r\n")
        status_line = head_lines[0] if head_lines else ""
        if not _HTTP_CONNECT_OK_RE.match(status_line):
            raise WebSocketError(f"HTTP CONNECT proxy refused tunnel: {status_line or '<empty>'}")
        if sep + 4 < len(buf):
            raise WebSocketError("unexpected trailing bytes after HTTP CONNECT response headers")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


class SyncWebSocketClient:
    """Blocking RFC 6455 WebSocket client over stdlib socket/ssl for native CLI & tests."""

    def __init__(self, sock: socket.socket, initial_buffer: bytes = b"") -> None:
        self.sock = sock
        self._buf = bytearray(initial_buffer)
        self.closed = False

    @classmethod
    def connect(
        cls,
        host: str,
        port: int,
        path: str,
        *,
        use_tls: bool = False,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        ca_file: str | None = None,
        proxy: str | None = None,
        connect_to: str | None = None,
    ) -> "SyncWebSocketClient":
        clean_host = _validate_host_token(host, label="target host")
        clean_port = _validate_port(int(port), label="target")
        if not path or not path.startswith("/") or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in path):
            raise ValueError(f"invalid WebSocket request path {path!r}")
        if proxy and connect_to:
            raise ValueError("cannot specify both --proxy and --connect-to")

        if proxy:
            proxy_host, proxy_port, proxy_auth = parse_http_proxy_url(proxy)
            raw_sock = _open_http_connect_tunnel(
                proxy_host,
                proxy_port,
                clean_host,
                clean_port,
                proxy_auth=proxy_auth,
                timeout=timeout,
            )
        elif connect_to:
            conn_host, conn_port = parse_connect_to(connect_to)
            raw_sock = socket.create_connection((conn_host, conn_port), timeout=timeout)
        else:
            raw_sock = socket.create_connection((clean_host, clean_port), timeout=timeout)

        sock: socket.socket = raw_sock
        try:
            if use_tls:
                ctx = ssl.create_default_context(cafile=ca_file)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = ctx.wrap_socket(raw_sock, server_hostname=clean_host)
            sock.settimeout(timeout)

            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            expected_accept = compute_accept_key(ws_key)
            default_port = 443 if use_tls else 80
            host_fmt = f"[{clean_host}]" if ":" in clean_host else clean_host
            host_header = host_fmt if clean_port == default_port else f"{host_fmt}:{clean_port}"

            req_headers: dict[str, str] = {
                "Host": host_header,
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": ws_key,
                "Sec-WebSocket-Version": "13",
            }
            if headers:
                for k, v in headers.items():
                    if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
                        raise WebSocketError("invalid CR/LF in request header")
                    req_headers[k] = v

            lines = [f"GET {path} HTTP/1.1"]
            for k, v in req_headers.items():
                lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
            sock.sendall(raw_req)

            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise WebSocketError("connection closed during WebSocket handshake")
                buf.extend(chunk)
                if len(buf) > 32768:
                    raise WebSocketError("HTTP handshake response headers too large")

            sep = buf.index(b"\r\n\r\n")
            head_bytes = bytes(buf[:sep])
            leftover = bytes(buf[sep + 4 :])
            head_lines = head_bytes.decode("iso-8859-1").split("\r\n")
            if not head_lines or " 101 " not in head_lines[0]:
                status_line = head_lines[0] if head_lines else "<empty>"
                raise WebSocketError(f"WebSocket upgrade refused: {status_line}")

            resp_headers: dict[str, str] = {}
            for line in head_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()

            if resp_headers.get("sec-websocket-accept", "") != expected_accept:
                raise WebSocketError("invalid Sec-WebSocket-Accept from server")

            sock.settimeout(None)
            return cls(sock, initial_buffer=leftover)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def fileno(self) -> int:
        return self.sock.fileno()

    def has_buffered_data(self) -> bool:
        return len(self._buf) > 0

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                self.closed = True
                raise WebSocketClosed(1006, "EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_text(self, text: str) -> None:
        self.sock.sendall(encode_frame(OP_TEXT, text.encode("utf-8"), masked=True))

    def send_binary(self, data: bytes) -> None:
        self.sock.sendall(encode_frame(OP_BINARY, data, masked=True))

    def send_pong(self, payload: bytes = b"") -> None:
        self.sock.sendall(encode_frame(OP_PONG, payload[:MAX_CONTROL_BYTES], masked=True))

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        self.closed = True
        try:
            safe_code = sanitize_close_code(code)
            body = struct.pack("!H", safe_code) + reason.encode("utf-8")[:120]
            self.sock.sendall(encode_frame(OP_CLOSE, body, masked=True))
        except OSError:
            pass
        finally:
            try:
                self.sock.close()
            except OSError:
                pass

    def _read_single_frame(self) -> tuple[bool, int, bytes]:
        hdr = self._read_exact(2)
        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F
        if masked:
            raise WebSocketError("RFC 6455 forbids masked server-to-client frames")
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8))
        if length > MAX_FRAME_BYTES:
            raise WebSocketError("server frame exceeds 1 MiB limit", close_code=1009)
        payload = self._read_exact(length) if length else b""
        return fin, opcode, payload

    def recv(self, timeout: float | None = None) -> WSMessage:
        """Receives next complete message; handles Ping/Pong/Close automatically."""
        prev_timeout = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            frag_opcode: int | None = None
            frag_chunks: list[bytes] = []
            frag_total = 0
            while True:
                fin, opcode, payload = self._read_single_frame()
                if opcode == OP_PING:
                    self.send_pong(payload)
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode == OP_CLOSE:
                    code = 1000
                    reason = ""
                    if len(payload) >= 2:
                        (code,) = struct.unpack("!H", payload[:2])
                        reason = payload[2:].decode("utf-8", errors="replace")
                    self.close(code, "")
                    raise WebSocketClosed(code, reason)
                if opcode in (OP_TEXT, OP_BINARY):
                    if fin:
                        return WSMessage(opcode=opcode, payload=payload)
                    frag_opcode = opcode
                    frag_chunks = [payload]
                    frag_total = len(payload)
                    continue
                if opcode == OP_CONT:
                    if frag_opcode is None:
                        raise WebSocketError("unexpected continuation frame")
                    frag_total += len(payload)
                    if frag_total > MAX_FRAME_BYTES:
                        raise WebSocketError("fragmented message exceeds limit", close_code=1009)
                    frag_chunks.append(payload)
                    if fin:
                        return WSMessage(opcode=frag_opcode, payload=b"".join(frag_chunks))
                    continue
                raise WebSocketError(f"unsupported opcode 0x{opcode:x}")
        finally:
            if timeout is not None and not self.closed:
                try:
                    self.sock.settimeout(prev_timeout)
                except OSError:
                    pass
