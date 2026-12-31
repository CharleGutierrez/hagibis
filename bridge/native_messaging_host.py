#!/usr/bin/env python3
"""Mozilla Firefox Native Messaging Host relaying to Hagibis LocalIpcBus over AF_UNIX."""

from __future__ import annotations

import asyncio
import json
import logging
import logging.handlers
import os
import struct
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, BinaryIO, Dict, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import EXTENSION_ID, default_unix_socket_path  # noqa: E402
from bridge.firefox_process_controller import (  # noqa: E402
    inspect_memory_pressure,
    list_firefox_processes,
    set_process_nice,
    terminate_content_process,
)
from bridge.ipc_bus import unix_recv_json, unix_send_json  # noqa: E402

MAX_INBOUND_NATIVE_BYTES = 16 * 1024 * 1024  # Firefox -> Host stdin allows >1 MiB (e.g. screenshots)
MAX_OUTBOUND_NATIVE_BYTES = 1024 * 1024  # Exact Mozilla Host -> Extension 1 MiB ceiling
MAX_NATIVE_MSG_BYTES = MAX_OUTBOUND_NATIVE_BYTES  # Backwards-compat alias for outbound 1 MiB cap
SAFE_OUTBOUND_LIMIT = MAX_OUTBOUND_NATIVE_BYTES - 128


def _setup_logging() -> logging.Logger:
    log_dir = Path.home() / ".hgb" / "logs"
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(
            logging.handlers.RotatingFileHandler(
                log_dir / "native_host.log",
                maxBytes=2 * 1024 * 1024,
                backupCount=2,
                encoding="utf-8",
            )
        )
    except OSError:
        pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=handlers,
    )
    return logging.getLogger("hagibis.bridge.native_host")


def _discover_local_ide_token(port: int = 4173) -> Optional[str]:
    """Reads per-session IDE bearer token from ~/.hgb/ide_session_<port>.json if owned by current UID."""
    try:
        cand = Path.home() / ".hgb" / f"ide_session_{port}.json"
        if not cand.is_file():
            return None
        st = cand.stat()
        if st.st_uid != os.getuid():
            return None
        data = json.loads(cand.read_text(encoding="utf-8"))
        tok = data.get("token")
        if isinstance(tok, str) and tok.strip():
            return tok.strip()
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    return None


LOGGER = _setup_logging()


def read_native_message(stream: BinaryIO) -> Optional[Dict[str, Any]]:
    """Reads one 4-byte little-endian length-prefixed JSON message from Firefox stdin."""
    hdr = stream.read(4)
    if not hdr:
        return None
    if len(hdr) != 4:
        raise EOFError("Truncated native messaging length prefix")
    (length,) = struct.unpack("<I", hdr)
    if length == 0 or length > MAX_INBOUND_NATIVE_BYTES:
        raise ValueError(f"Native message size {length} outside allowed 1..{MAX_INBOUND_NATIVE_BYTES} range")
    raw = stream.read(length)
    if len(raw) != length:
        raise EOFError("Truncated native messaging JSON body")
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Native message root JSON must be an object")
    return obj


def write_native_message(stream: BinaryIO, payload: Dict[str, Any]) -> None:
    """Writes one 4-byte little-endian length-prefixed JSON message to Firefox stdout."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > SAFE_OUTBOUND_LIMIT:
        err_payload: Dict[str, Any] = {
            "type": "bridge_error",
            "error": "outbound_payload_too_large",
            "byte_len": len(raw),
            "max_bytes": SAFE_OUTBOUND_LIMIT,
        }
        if payload.get("request_id") is not None:
            err_payload["request_id"] = payload.get("request_id")
        raw = json.dumps(err_payload, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack("<I", len(raw)) + raw)
    stream.flush()


class NativeMessagingBridge:
    def __init__(self, unix_sock_path: Optional[Path] = None) -> None:
        self.unix_sock_path = unix_sock_path or default_unix_socket_path()
        self._stdout_lock = asyncio.Lock()
        self._ipc_writer: Optional[asyncio.StreamWriter] = None
        self._pending_to_ipc: deque[Dict[str, Any]] = deque(maxlen=256)
        self._stop_event = asyncio.Event()

    async def _send_to_firefox(self, msg: Dict[str, Any]) -> None:
        async with self._stdout_lock:
            await asyncio.to_thread(write_native_message, sys.stdout.buffer, msg)

    async def _ipc_pump(self) -> None:
        backoff = 0.5
        while not self._stop_event.is_set():
            if not self.unix_sock_path.exists():
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2.0, 10.0)
                continue
            try:
                reader, writer = await asyncio.open_unix_connection(str(self.unix_sock_path))
                self._ipc_writer = writer
                backoff = 0.5
                LOGGER.info("Connected to LocalIpcBus at %s", self.unix_sock_path)
                await unix_send_json(
                    writer,
                    {"op": "subscribe", "topics": ["firefox.cmd.*", "firefox.hmr.*", "hmr.*", "firefox.ext.proc_result"]},
                )
                while self._pending_to_ipc and not self._stop_event.is_set():
                    queued = self._pending_to_ipc.popleft()
                    try:
                        await unix_send_json(writer, queued)
                    except (ConnectionError, OSError):
                        self._pending_to_ipc.appendleft(queued)
                        raise
                while not self._stop_event.is_set():
                    evt = await unix_recv_json(reader)
                    if evt.get("type") == "event":
                        topic = evt.get("topic")
                        payload = evt.get("payload", {})
                        if topic == "firefox.ext.proc_result" and isinstance(payload, dict):
                            await self._send_to_firefox(
                                {
                                    "type": "host_rpc_result",
                                    "request_id": payload.get("request_id"),
                                    "rpc": payload.get("command"),
                                    "result": payload.get("result"),
                                    "ts_ms": payload.get("ts_ms") or evt.get("ts_ms") or int(time.time() * 1000),
                                }
                            )
                        else:
                            await self._send_to_firefox(
                                {
                                    "type": "ipc_command",
                                    "topic": topic,
                                    "payload": payload,
                                    "ts_ms": evt.get("ts_ms"),
                                }
                            )
            except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError) as exc:
                LOGGER.warning("IPC bus connection dropped (%s); reconnecting in %.1fs", exc, backoff)
            finally:
                if self._ipc_writer is not None:
                    self._ipc_writer.close()
                    try:
                        await self._ipc_writer.wait_closed()
                    except OSError:
                        pass
                    self._ipc_writer = None
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, 10.0)

    async def _stdin_pump(self) -> None:
        while not self._stop_event.is_set():
            try:
                msg = await asyncio.to_thread(read_native_message, sys.stdin.buffer)
            except (EOFError, ValueError, json.JSONDecodeError) as exc:
                LOGGER.error("Invalid/closed Firefox native stdin: %s", exc)
                break
            if msg is None:
                LOGGER.info("Firefox closed native messaging port (EOF)")
                break

            mtype = str(msg.get("type", "event")).strip() or "event"
            if mtype == "ping":
                now_ms = int(time.time() * 1000)
                await self._send_to_firefox(
                    {
                        "type": "pong",
                        "request_id": msg.get("request_id"),
                        "client_ts_ms": msg.get("client_ts_ms"),
                        "host_ts_ms": now_ms,
                        "ts_ms": now_ms,
                    }
                )
                continue

            if mtype in ("host_proc_list", "host_proc_nice", "host_proc_terminate", "host_mem_pressure"):
                if mtype == "host_proc_list":
                    res = await asyncio.to_thread(list_firefox_processes)
                elif mtype == "host_proc_nice":
                    try:
                        res = await asyncio.to_thread(
                            set_process_nice,
                            int(msg.get("pid", 0)),
                            int(msg.get("nice", 10)),
                        )
                    except (TypeError, ValueError) as exc:
                        res = {"ok": False, "error": f"invalid_args: {exc}"}
                elif mtype == "host_proc_terminate":
                    try:
                        res = await asyncio.to_thread(
                            terminate_content_process,
                            int(msg.get("pid", 0)),
                            force=bool(msg.get("force", False)),
                        )
                    except (TypeError, ValueError) as exc:
                        res = {"ok": False, "error": f"invalid_args: {exc}"}
                else:
                    res = await asyncio.to_thread(inspect_memory_pressure)
                await self._send_to_firefox(
                    {
                        "type": "host_rpc_result",
                        "request_id": msg.get("request_id"),
                        "rpc": mtype,
                        "result": res,
                        "ts_ms": int(time.time() * 1000),
                    }
                )
                continue

            if mtype in ("heal_proposals_list", "heal_patch_approve", "heal_patch_rollback", "browser_inbox_list"):
                if msg.get("tab_id") is not None and not msg.get("request_id"):
                    LOGGER.warning("Rejected page-originated privileged command topic: %r", mtype)
                    continue
                envelope = {
                    "op": "publish",
                    "topic": f"firefox.cmd.{mtype}",
                    "payload": {**msg, "command": mtype},
                }
            else:
                envelope = {
                    "op": "publish",
                    "topic": f"firefox.ext.{mtype}",
                    "payload": msg,
                }
            if self._ipc_writer is not None:
                try:
                    await unix_send_json(self._ipc_writer, envelope)
                except (ConnectionError, OSError) as exc:
                    LOGGER.warning("Failed forwarding extension message to IPC bus: %s", exc)
                    self._pending_to_ipc.append(envelope)
                    await self._send_to_firefox(
                        {
                            "type": "bridge_status",
                            "ipc_connected": False,
                            "queued_type": mtype,
                            "queued_count": len(self._pending_to_ipc),
                        }
                    )
            else:
                self._pending_to_ipc.append(envelope)
                await self._send_to_firefox(
                    {
                        "type": "bridge_status",
                        "ipc_connected": False,
                        "queued_type": mtype,
                        "queued_count": len(self._pending_to_ipc),
                    }
                )
        self._stop_event.set()

    async def run(self) -> None:
        if len(sys.argv) >= 3 and sys.argv[2] != EXTENSION_ID:
            LOGGER.error("Rejected unauthorized extension ID: %r", sys.argv[2])
            return
        ready_msg: Dict[str, Any] = {
            "type": "host_ready",
            "pid": os.getpid(),
            "extension_id": EXTENSION_ID,
        }
        ide_tok = _discover_local_ide_token(4173)
        if ide_tok:
            ready_msg["ide_token"] = ide_tok
        await self._send_to_firefox(ready_msg)
        ipc_task = asyncio.create_task(self._ipc_pump())
        try:
            await self._stdin_pump()
        finally:
            self._stop_event.set()
            ipc_task.cancel()
            await asyncio.gather(ipc_task, return_exceptions=True)


def main() -> None:
    asyncio.run(NativeMessagingBridge().run())


if __name__ == "__main__":
    main()
