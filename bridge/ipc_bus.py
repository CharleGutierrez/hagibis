#!/usr/bin/env python3
"""Pure Python 3.12 stdlib asyncio Local IPC Bus (RFC 6455 WebSocket + Linux AF_UNIX)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, Optional, Set
from urllib.parse import parse_qs, urlsplit

from bridge import (
    assert_posix_storage,
    default_token_path,
    default_unix_socket_path,
)

LOGGER = logging.getLogger("hagibis.bridge.ipc_bus")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_HTTP_HEADER_BYTES = 16 * 1024

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def load_or_create_bearer_token(token_path: Optional[Path] = None) -> str:
    """Loads existing 0o600 bearer token or creates a fresh 256-bit token atomically."""
    path = token_path or default_token_path()
    assert_posix_storage(path, "IPC bearer token")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        tok = path.read_text(encoding="utf-8").strip()
        if len(tok) >= 32:
            os.chmod(path, 0o600)
            return tok
    tok = secrets.token_urlsafe(32)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (tok + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return tok


def ws_encode_frame(payload: bytes, opcode: int = OP_TEXT, mask: bool = False) -> bytes:
    """Encodes a single RFC 6455 frame (server frames mask=False; client frames mask=True)."""
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"WebSocket payload exceeds {MAX_FRAME_BYTES} bytes")
    first = 0x80 | (opcode & 0x0F)
    mask_bit = 0x80 if mask else 0x00
    n = len(payload)
    if n < 126:
        header = struct.pack("!BB", first, mask_bit | n)
    elif n <= 0xFFFF:
        header = struct.pack("!BBH", first, mask_bit | 126, n)
    else:
        header = struct.pack("!BBQ", first, mask_bit | 127, n)

    if not mask:
        return header + payload
    mkey = os.urandom(4)
    masked = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
    return header + mkey + masked


async def ws_read_frame(
    reader: asyncio.StreamReader,
    *,
    expect_masked: bool,
    max_bytes: int = MAX_FRAME_BYTES,
) -> tuple[bool, int, bytes]:
    """Reads one RFC 6455 frame and returns (fin, opcode, unmasked_payload)."""
    hdr = await reader.readexactly(2)
    b0, b1 = hdr[0], hdr[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    if expect_masked and not masked:
        raise ValueError("Client RFC 6455 frame missing required mask bit")
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > max_bytes:
        raise ValueError(f"Frame length {length} exceeds max {max_bytes}")

    mask_key = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length) if length else b""
    if masked and data:
        data = bytes(b ^ mask_key[i & 3] for i, b in enumerate(data))
    return fin, opcode, data


async def unix_send_json(writer: asyncio.StreamWriter, obj: Dict[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError(f"Unix IPC message too large ({len(raw)} bytes)")
    writer.write(struct.pack("!I", len(raw)) + raw)
    await writer.drain()


async def unix_recv_json(reader: asyncio.StreamReader) -> Dict[str, Any]:
    hdr = await reader.readexactly(4)
    (length,) = struct.unpack("!I", hdr)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"Invalid Unix IPC frame length: {length}")
    raw = await reader.readexactly(length)
    return json.loads(raw.decode("utf-8"))


@dataclass(eq=False)
class _Peer:
    peer_id: str
    transport: str  # "ws" | "unix"
    writer: asyncio.StreamWriter
    topics: Set[str] = field(default_factory=lambda: {"*"})
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send_json(self, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        async with self.send_lock:
            if self.transport == "ws":
                self.writer.write(ws_encode_frame(raw, opcode=OP_TEXT, mask=False))
            else:
                self.writer.write(struct.pack("!I", len(raw)) + raw)
            await self.writer.drain()


def _topic_matches(pattern: str, topic: str) -> bool:
    if pattern == "*" or pattern == topic:
        return True
    if pattern.endswith(".*"):
        return topic.startswith(pattern[:-1])
    return False


class LocalIpcBus:
    """Dual-transport (127.0.0.1 WebSocket + Linux AF_UNIX) topic pub/sub IPC daemon."""

    def __init__(
        self,
        *,
        ws_host: str = "127.0.0.1",
        ws_port: int = 8765,
        unix_socket_path: Optional[Path] = None,
        bearer_token: Optional[str] = None,
    ) -> None:
        if ws_host not in ("127.0.0.1", "::1"):
            raise ValueError(f"LocalIpcBus strictly forbids non-loopback bind host: {ws_host!r}")
        self.ws_host = ws_host
        self.ws_port = ws_port
        self.unix_socket_path = unix_socket_path or default_unix_socket_path()
        assert_posix_storage(self.unix_socket_path, "AF_UNIX IPC socket")
        self.bearer_token = bearer_token or load_or_create_bearer_token()
        self._ws_server: Optional[asyncio.AbstractServer] = None
        self._unix_server: Optional[asyncio.AbstractServer] = None
        self._peers: Dict[str, _Peer] = {}
        self._local_handlers: Dict[str, list[Callable[[Dict[str, Any]], Any]]] = {}
        self._seq = 0
        self.bound_ws_port: int = ws_port
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._bg_thread: Optional[threading.Thread] = None
        self._bg_stop: Optional[asyncio.Event] = None

    def register_local_handler(
        self, topic_pattern: str, handler: Callable[[Dict[str, Any]], Any]
    ) -> None:
        self._local_handlers.setdefault(topic_pattern, []).append(handler)

    def subscribe(
        self, topic_pattern: str, handler: Callable[[Dict[str, Any]], Any]
    ) -> None:
        """Alias for register_local_handler (compatible with daemon/sync callers)."""
        self.register_local_handler(topic_pattern, handler)

    def _prepare_unix_socket_path(self) -> None:
        p = self.unix_socket_path
        p.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(p.parent, 0o700)
        if p.exists():
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.5)
                probe.connect(str(p))
            except (ConnectionRefusedError, FileNotFoundError, OSError):
                try:
                    p.unlink()
                except FileNotFoundError:
                    pass
            else:
                probe.close()
                raise RuntimeError(f"Active Hagibis IPC bus already listening on {p}")
            finally:
                probe.close()

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._prepare_unix_socket_path()
        self._ws_server = await asyncio.start_server(
            self._handle_ws_client, host=self.ws_host, port=self.ws_port
        )
        if self._ws_server.sockets:
            self.bound_ws_port = int(self._ws_server.sockets[0].getsockname()[1])

        self._unix_server = await asyncio.start_unix_server(
            self._handle_unix_client, path=str(self.unix_socket_path)
        )
        os.chmod(self.unix_socket_path, 0o600)
        LOGGER.info(
            "LocalIpcBus listening ws://%s:%d and unix://%s",
            self.ws_host,
            self.bound_ws_port,
            self.unix_socket_path,
        )

    async def stop(self) -> None:
        for peer in list(self._peers.values()):
            peer.writer.close()
        self._peers.clear()
        for srv in (self._ws_server, self._unix_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()
        self._ws_server = None
        self._unix_server = None
        if self.unix_socket_path.exists():
            try:
                self.unix_socket_path.unlink()
            except OSError:
                pass
        self._loop = None

    def start_in_background(self, timeout_s: float = 5.0) -> None:
        """Runs this asyncio IPC bus on a dedicated background daemon thread."""
        if self._bg_thread is not None and self._bg_thread.is_alive():
            return
        ready = threading.Event()
        err_holder: list[BaseException] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            stop_ev = asyncio.Event()
            self._bg_stop = stop_ev

            async def _serve() -> None:
                try:
                    await self.start()
                except BaseException as exc:
                    err_holder.append(exc)
                    ready.set()
                    return
                ready.set()
                await stop_ev.wait()
                await self.stop()

            try:
                loop.run_until_complete(_serve())
            finally:
                loop.close()

        self._bg_thread = threading.Thread(target=_runner, name="hgb-firefox-ipc-bus", daemon=True)
        self._bg_thread.start()
        if not ready.wait(timeout=timeout_s):
            raise TimeoutError("Timed out starting LocalIpcBus background thread")
        if err_holder:
            raise err_holder[0]

    def stop_background(self, timeout_s: float = 5.0) -> None:
        loop = self._loop
        stop_ev = self._bg_stop
        if loop is not None and stop_ev is not None and loop.is_running():
            loop.call_soon_threadsafe(stop_ev.set)
        if self._bg_thread is not None and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=timeout_s)
        self._bg_thread = None
        self._bg_stop = None

    def publish_threadsafe(
        self,
        topic: str,
        payload: Dict[str, Any],
        *,
        source: str = "bus",
    ) -> Optional[int]:
        """Thread-safe publish for synchronous callers (e.g., HmrFileWatcher)."""
        loop = self._loop
        if loop is None or not loop.is_running():
            return None
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(self.publish(topic, payload, source=source))
            return None
        fut = asyncio.run_coroutine_threadsafe(self.publish(topic, payload, source=source), loop)
        try:
            return fut.result(timeout=2.0)
        except Exception:
            return None

    async def publish(
        self,
        topic: str,
        payload: Dict[str, Any],
        *,
        source: str = "bus",
        exclude_peer_id: Optional[str] = None,
    ) -> int:
        self._seq += 1
        envelope = {
            "type": "event",
            "seq": self._seq,
            "ts_ms": int(time.time() * 1000),
            "topic": topic,
            "source": source,
            "payload": payload,
        }
        delivered = 0
        stale: list[str] = []
        for pid, peer in list(self._peers.items()):
            if pid == exclude_peer_id:
                continue
            if any(_topic_matches(pat, topic) for pat in peer.topics):
                try:
                    await peer.send_json(envelope)
                    delivered += 1
                except (ConnectionError, OSError):
                    stale.append(pid)
        for pid in stale:
            self._peers.pop(pid, None)
        for pat, handlers in list(self._local_handlers.items()):
            if _topic_matches(pat, topic):
                for cb in handlers:
                    res = cb(envelope)
                    delivered += 1
                    if asyncio.iscoroutine(res):
                        asyncio.create_task(res)
        return delivered

    async def _dispatch_message(self, peer: _Peer, msg: Dict[str, Any]) -> None:
        op = str(msg.get("op", msg.get("type", ""))).lower()
        if op == "ping":
            await peer.send_json({"type": "pong", "ts_ms": int(time.time() * 1000)})
        elif op == "subscribe":
            topics = msg.get("topics")
            if isinstance(topics, list) and topics:
                peer.topics = {str(t) for t in topics if str(t).strip()}
            await peer.send_json({"type": "subscribed", "topics": sorted(peer.topics)})
        elif op == "publish":
            topic = str(msg.get("topic", "default")).strip() or "default"
            payload = dict(msg.get("payload")) if isinstance(msg.get("payload"), dict) else {"data": msg.get("payload")}
            if "id" in msg and "request_id" not in payload:
                payload["request_id"] = msg["id"]
            count = await self.publish(topic, payload, source=peer.peer_id, exclude_peer_id=peer.peer_id)
            if "id" in msg:
                await peer.send_json({"type": "ack", "id": msg["id"], "delivered": count})
        else:
            await peer.send_json({"type": "error", "error": f"Unknown op: {op!r}"})

    async def _handle_unix_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        sock = writer.get_extra_info("socket")
        peer_cred_opt = getattr(socket, "SO_PEERCRED", None)
        if sock is not None and peer_cred_opt is not None:
            try:
                _pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, peer_cred_opt, 12))
                if uid != os.getuid():
                    LOGGER.warning("Rejected AF_UNIX peer with mismatched UID %d", uid)
                    writer.close()
                    return
            except OSError:
                pass

        peer_id = f"unix-{secrets.token_hex(4)}"
        peer = _Peer(peer_id=peer_id, transport="unix", writer=writer)
        self._peers[peer_id] = peer
        try:
            await peer.send_json({"type": "hello", "peer_id": peer_id, "transport": "unix"})
            while True:
                msg = await unix_recv_json(reader)
                if isinstance(msg, dict):
                    await self._dispatch_message(peer, msg)
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, json.JSONDecodeError):
            pass
        finally:
            self._peers.pop(peer_id, None)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_ws_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            if len(raw_hdr) > MAX_HTTP_HEADER_BYTES:
                writer.write(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                await writer.drain()
                return
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            writer.close()
            return

        lines = raw_hdr.decode("iso-8859-1", errors="replace").split("\r\n")
        req_parts = lines[0].split(" ")
        if len(req_parts) < 2 or req_parts[0] != "GET":
            writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        supplied = ""
        auth_hdr = headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            supplied = auth_hdr[7:].strip()
        else:
            qs = parse_qs(urlsplit(req_parts[1]).query)
            if "token" in qs and qs["token"]:
                supplied = qs["token"][0]

        if not hmac.compare_digest(supplied, self.bearer_token):
            writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        ws_key = headers.get("sec-websocket-key", "")
        if not ws_key or headers.get("upgrade", "").lower() != "websocket":
            writer.write(b"HTTP/1.1 426 Upgrade Required\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        writer.write(resp)
        await writer.drain()

        peer_id = f"ws-{secrets.token_hex(4)}"
        peer = _Peer(peer_id=peer_id, transport="ws", writer=writer)
        self._peers[peer_id] = peer
        fragments = bytearray()
        try:
            await peer.send_json({"type": "hello", "peer_id": peer_id, "transport": "ws"})
            while True:
                fin, opcode, data = await ws_read_frame(reader, expect_masked=True)
                if opcode == OP_CLOSE:
                    async with peer.send_lock:
                        writer.write(ws_encode_frame(data[:2], opcode=OP_CLOSE, mask=False))
                        await writer.drain()
                    break
                if opcode == OP_PING:
                    async with peer.send_lock:
                        writer.write(ws_encode_frame(data, opcode=OP_PONG, mask=False))
                        await writer.drain()
                    continue
                if opcode == OP_PONG:
                    continue
                if opcode in (OP_TEXT, OP_BIN):
                    fragments = bytearray(data)
                elif opcode == OP_CONT:
                    fragments.extend(data)
                    if len(fragments) > MAX_FRAME_BYTES:
                        raise ValueError("Fragmented message exceeded MAX_FRAME_BYTES")
                if fin and fragments:
                    msg = json.loads(bytes(fragments).decode("utf-8"))
                    fragments.clear()
                    if isinstance(msg, dict):
                        await self._dispatch_message(peer, msg)
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, json.JSONDecodeError):
            pass
        finally:
            self._peers.pop(peer_id, None)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def _main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    bus = LocalIpcBus(ws_port=int(os.environ.get("HGB_BRIDGE_WS_PORT", "8765")))
    await bus.start()
    try:
        await asyncio.Event().wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await bus.stop()


if __name__ == "__main__":
    asyncio.run(_main())
