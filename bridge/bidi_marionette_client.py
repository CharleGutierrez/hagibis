#!/usr/bin/env python3
"""Pure Python 3.12 stdlib Marionette + WebDriver BiDi Client & Firefox Process Supervisor."""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import http.client
import json
import logging
import os
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import assert_posix_storage, resolve_firefox_profile_dir  # noqa: E402
from bridge.ipc_bus import (  # noqa: E402
    OP_BIN,
    OP_CLOSE,
    OP_CONT,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    WS_GUID,
    ws_encode_frame,
    ws_read_frame,
)
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    validate_outbound_url,
)

LOGGER = logging.getLogger("hagibis.bridge.bidi_marionette")

DEFAULT_BIDI_EVENTS: tuple[str, ...] = (
    "log.entryAdded",
    "network.beforeRequestSent",
    "network.responseCompleted",
    "network.fetchError",
    "browsingContext.domContentLoaded",
    "script.message",
)


def guard_browser_url(url: str, *, allow_local_dev: bool = False) -> str:
    """Enforces Hagibis SSRF & URI scheme policy prior to any Firefox navigation."""
    cleaned = (url or "").strip()
    if cleaned == "about:blank":
        return cleaned
    lower = cleaned.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        raise SandboxSecurityError(f"Blocked unsafe Firefox navigation URI: {url!r}")
    validate_outbound_url(cleaned, allow_private_loopback=allow_local_dev)
    return cleaned


class MarionetteError(RuntimeError):
    def __init__(self, error: str, message: str, stacktrace: str = "") -> None:
        super().__init__(f"Marionette {error}: {message}")
        self.error = error
        self.message = message
        self.stacktrace = stacktrace


class MarionetteClient:
    """Wire-accurate Mozilla Marionette protocol v3 client over loopback TCP."""

    def __init__(self, host: str = "127.0.0.1", port: int = 2828, timeout: float = 15.0) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError(f"MarionetteClient restricted to loopback host, got {host!r}")
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._msg_id = 0
        self._io_lock = asyncio.Lock()
        self.session_id: Optional[str] = None
        self.handshake: Dict[str, Any] = {}

    async def connect(self) -> Dict[str, Any]:
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=self.timeout
        )
        hello = await asyncio.wait_for(self._read_packet(), timeout=self.timeout)
        if not isinstance(hello, dict) or hello.get("marionetteProtocol") != 3:
            await self.close()
            raise MarionetteError("handshake_error", f"Expected marionetteProtocol==3, got {hello!r}")
        self.handshake = hello
        return hello

    async def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except OSError:
                pass
        self._reader = None
        self._writer = None
        self.session_id = None

    async def _read_packet(self) -> Any:
        assert self._reader is not None
        len_bytes = bytearray()
        while True:
            ch = await self._reader.readexactly(1)
            if ch == b":":
                break
            if not ch.isdigit() or len(len_bytes) > 10:
                raise MarionetteError("framing_error", f"Malformed length prefix: {len_bytes!r}{ch!r}")
            len_bytes.extend(ch)
        byte_len = int(len_bytes.decode("ascii"))
        if byte_len <= 0 or byte_len > 16 * 1024 * 1024:
            raise MarionetteError("framing_error", f"Invalid Marionette packet length: {byte_len}")
        raw = await self._reader.readexactly(byte_len)
        return json.loads(raw.decode("utf-8"))

    async def command(self, name: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        async with self._io_lock:
            if self._writer is None or self._reader is None:
                raise MarionetteError("not_connected", "Marionette TCP socket is not connected")
            self._msg_id += 1
            mid = self._msg_id
            raw = json.dumps([0, mid, name, params or {}], separators=(",", ":")).encode("utf-8")
            self._writer.write(f"{len(raw)}:".encode("ascii") + raw)
            await self._writer.drain()

            resp = await asyncio.wait_for(self._read_packet(), timeout=self.timeout)
            if not isinstance(resp, list) or len(resp) != 4 or resp[0] != 1 or resp[1] != mid:
                raise MarionetteError("protocol_error", f"Unexpected response packet: {resp!r}")
            err, result = resp[2], resp[3]
            if err is not None:
                raise MarionetteError(
                    str(err.get("error", "unknown")),
                    str(err.get("message", "")),
                    str(err.get("stacktrace", "")),
                )
            return result if isinstance(result, dict) else {"value": result}

    async def new_session(self, capabilities: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        res = await self.command("WebDriver:NewSession", {"capabilities": capabilities or {}})
        self.session_id = str(res.get("sessionId", ""))
        return res

    async def navigate(self, url: str, *, allow_local_dev: bool = False) -> Dict[str, Any]:
        safe_url = guard_browser_url(url, allow_local_dev=allow_local_dev)
        return await self.command("WebDriver:Navigate", {"url": safe_url})

    async def get_current_url(self) -> str:
        res = await self.command("WebDriver:GetCurrentURL", {})
        return str(res.get("value", ""))

    async def get_context(self) -> str:
        res = await self.command("Marionette:GetContext", {})
        return str(res.get("value", ""))

    async def set_context(self, value: str, *, allow_chrome: bool = False) -> Dict[str, Any]:
        if value not in ("content", "chrome"):
            raise ValueError(f"Marionette context must be 'content' or 'chrome', got {value!r}")
        if value == "chrome" and not allow_chrome:
            raise PermissionError(
                "Refusing to switch Marionette to privileged 'chrome' context without allow_chrome=True"
            )
        return await self.command("Marionette:SetContext", {"value": value})

    async def execute_script(
        self, script: str, args: Optional[List[Any]] = None, *, sandbox: Optional[str] = "default"
    ) -> Any:
        res = await self.command(
            "WebDriver:ExecuteScript",
            {"script": script, "args": args or [], "sandbox": sandbox},
        )
        return res.get("value")

    async def perform_actions(self, actions: List[Dict[str, Any]]) -> Dict[str, Any]:
        return await self.command("WebDriver:PerformActions", {"actions": actions})

    async def take_screenshot(self, *, full: bool = False) -> str:
        res = await self.command("WebDriver:TakeScreenshot", {"full": bool(full)})
        return str(res.get("value", ""))

    async def install_temporary_addon(self, extension_dir: Path) -> Dict[str, Any]:
        return await self.command(
            "Addon:Install",
            {"path": str(extension_dir.resolve()), "temporary": True},
        )

    async def get_window_handles(self) -> List[str]:
        res = await self.command("WebDriver:GetWindowHandles", {})
        val = res.get("value")
        if isinstance(val, list):
            return [str(h) for h in val]
        return []

    async def switch_to_window(self, handle: str) -> Dict[str, Any]:
        return await self.command("WebDriver:SwitchToWindow", {"handle": str(handle)})

    async def get_window_rect(self) -> Dict[str, Any]:
        return await self.command("WebDriver:GetWindowRect", {})

    async def set_window_rect(
        self,
        *,
        x: Optional[int] = None,
        y: Optional[int] = None,
        width: Optional[int] = None,
        height: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, int] = {}
        if x is not None:
            params["x"] = int(x)
        if y is not None:
            params["y"] = int(y)
        if width is not None:
            params["width"] = int(width)
        if height is not None:
            params["height"] = int(height)
        return await self.command("WebDriver:SetWindowRect", params)

    async def maximize_window(self) -> Dict[str, Any]:
        return await self.command("WebDriver:MaximizeWindow", {})

    async def delete_session(self) -> Dict[str, Any]:
        res = await self.command("WebDriver:DeleteSession", {})
        self.session_id = None
        return res


class AsyncWebSocketClient:
    """Zero-dependency asyncio RFC 6455 client restricted to loopback ws:// endpoints."""

    def __init__(self, ws_url: str, *, headers: Optional[Dict[str, str]] = None, timeout: float = 15.0) -> None:
        parsed = urlsplit(ws_url)
        if parsed.scheme != "ws":
            raise ValueError(f"Only local ws:// supported, got {ws_url!r}")
        if (parsed.hostname or "") not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"AsyncWebSocketClient restricted to loopback host, got {parsed.hostname!r}")
        self.ws_url = ws_url
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        self.extra_headers = headers or {}
        self.timeout = float(timeout)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._send_lock = asyncio.Lock()

    async def connect(self) -> None:
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=self.timeout
        )
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        hdr_lines = [
            f"GET {self.path} HTTP/1.1",
            f"Host: {self.host}:{self.port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in self.extra_headers.items():
            hdr_lines.append(f"{k}: {v}")
        self._writer.write(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii"))
        await self._writer.drain()

        raw_resp = await asyncio.wait_for(self._reader.readuntil(b"\r\n\r\n"), timeout=self.timeout)
        lines = raw_resp.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines or " 101 " not in lines[0]:
            await self.close()
            raise ConnectionError(f"WebSocket handshake failed: {lines[0] if lines else 'empty'}")
        resp_hdrs: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()
        if resp_hdrs.get("sec-websocket-accept") != expected_accept:
            await self.close()
            raise ConnectionError("Invalid Sec-WebSocket-Accept from server")

    async def send_text(self, text: str) -> None:
        assert self._writer is not None
        frame = ws_encode_frame(text.encode("utf-8"), opcode=OP_TEXT, mask=True)
        async with self._send_lock:
            self._writer.write(frame)
            await self._writer.drain()

    async def recv_text(self) -> Optional[str]:
        assert self._reader is not None and self._writer is not None
        fragments = bytearray()
        while True:
            fin, opcode, data = await ws_read_frame(self._reader, expect_masked=False)
            if opcode == OP_CLOSE:
                async with self._send_lock:
                    self._writer.write(ws_encode_frame(data[:2], opcode=OP_CLOSE, mask=True))
                    await self._writer.drain()
                return None
            if opcode == OP_PING:
                async with self._send_lock:
                    self._writer.write(ws_encode_frame(data, opcode=OP_PONG, mask=True))
                    await self._writer.drain()
                continue
            if opcode == OP_PONG:
                continue
            if opcode in (OP_TEXT, OP_BIN):
                fragments = bytearray(data)
            elif opcode == OP_CONT:
                fragments.extend(data)
            if fin:
                return bytes(fragments).decode("utf-8")

    async def close(self) -> None:
        if self._writer is not None:
            try:
                async with self._send_lock:
                    self._writer.write(ws_encode_frame(b"", opcode=OP_CLOSE, mask=True))
                    await self._writer.drain()
            except OSError:
                pass
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except OSError:
                pass
        self._reader = None
        self._writer = None


def cubic_bezier_points(
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    *,
    steps: int = 18,
    jitter_px: float = 1.5,
) -> List[tuple[int, int]]:
    """Generates smooth human-like integer viewport coordinates along a randomized cubic Bezier curve."""
    steps = max(4, int(steps))
    dx, dy = x1 - x0, y1 - y0
    spread = max(12.0, min(140.0, (dx * dx + dy * dy) ** 0.5 * 0.25))
    cx1 = x0 + dx * 0.30 + random.uniform(-spread, spread)
    cy1 = y0 + dy * 0.30 + random.uniform(-spread, spread)
    cx2 = x0 + dx * 0.72 + random.uniform(-spread, spread)
    cy2 = y0 + dy * 0.72 + random.uniform(-spread, spread)

    pts: List[tuple[int, int]] = []
    for i in range(1, steps + 1):
        u = i / steps
        t = u * u * (3.0 - 2.0 * u)
        mt = 1.0 - t
        bx = (mt**3) * x0 + 3 * (mt**2) * t * cx1 + 3 * mt * (t**2) * cx2 + (t**3) * x1
        by = (mt**3) * y0 + 3 * (mt**2) * t * cy1 + 3 * mt * (t**2) * cy2 + (t**3) * y1
        if i < steps and jitter_px > 0:
            bx += random.uniform(-jitter_px, jitter_px)
            by += random.uniform(-jitter_px, jitter_px)
        pts.append((max(0, int(round(bx))), max(0, int(round(by)))))
    return pts


def bidi_event_to_browser_incident(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Normalizes BiDi events to match `crates/hgb-core/src/browser_snoop.rs::BrowserIncident`."""
    method = str(event.get("method", ""))
    params = event.get("params") or {}
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    if method == "log.entryAdded":
        level = str(params.get("level", "info")).lower()
        if level not in ("error", "warn", "warning"):
            return None
        etype = str(params.get("type", "console"))
        text = str(params.get("text", ""))[:1024]
        stack = params.get("stackTrace") or {}
        frames = stack.get("callFrames") or []
        stack_str = "\n".join(
            f"  at {f.get('functionName') or '<anon>'} ({f.get('url')}:{f.get('lineNumber')}:{f.get('columnNumber')})"
            for f in frames[:12]
        )
        top = frames[0] if frames else {}
        if etype == "javascript":
            kind = {
                "UnhandledDomException": {
                    "exception_type": "JavaScriptError",
                    "message": text,
                    "stack_trace": stack_str,
                }
            }
            severity = "Fatal"
        else:
            kind = {
                "ConsoleError": {
                    "message": text,
                    "stack_trace": stack_str or None,
                    "source_url": top.get("url"),
                    "line": top.get("lineNumber"),
                    "col": top.get("columnNumber"),
                }
            }
            severity = "Error" if level == "error" else "Warning"
        return {
            "id": f"bidi-{secrets.token_hex(4)}",
            "timestamp_rfc3339": now_iso,
            "severity": severity,
            "kind": kind,
        }

    if method == "network.responseCompleted":
        resp = params.get("response") or {}
        req = params.get("request") or {}
        status = int(resp.get("status", 0))
        if status < 400:
            return None
        return {
            "id": f"net-{secrets.token_hex(4)}",
            "timestamp_rfc3339": now_iso,
            "severity": "Error" if status >= 500 else "Warning",
            "kind": {
                "NetworkFailure": {
                    "url": str(req.get("url", resp.get("url", "")))[:512],
                    "method": str(req.get("method", "GET")),
                    "status_code": status,
                    "error_text": str(resp.get("statusText", "")) or None,
                    "duration_ms": int((params.get("timestamp") or 0) % 60000),
                }
            },
        }
    return None


class WebDriverBiDiError(RuntimeError):
    def __init__(self, error: str, message: str) -> None:
        super().__init__(f"BiDi {error}: {message}")
        self.error = error
        self.message = message


class WebDriverBiDiClient:
    """Direct W3C WebDriver BiDi JSON-RPC client over Firefox Remote Agent / geckodriver."""

    def __init__(self, ws_url: str = "ws://127.0.0.1:9222/session", timeout: float = 20.0) -> None:
        self.ws_url = ws_url
        self.timeout = float(timeout)
        self._ws = AsyncWebSocketClient(ws_url, timeout=timeout)
        self._cmd_id = 0
        self._pending: Dict[int, asyncio.Future[Dict[str, Any]]] = {}
        self._listeners: Dict[str, List[Callable[[Dict[str, Any]], Awaitable[None]]]] = {}
        self._reader_task: Optional[asyncio.Task[None]] = None
        self.session_id: Optional[str] = None
        self._cursor_xy: tuple[float, float] = (10.0, 10.0)

    def on_event(self, method: str, callback: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        self._listeners.setdefault(method, []).append(callback)

    async def connect(self) -> None:
        await self._ws.connect()
        self._reader_task = asyncio.create_task(self._recv_loop())

    async def close(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            await asyncio.gather(self._reader_task, return_exceptions=True)
            self._reader_task = None
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("BiDi connection closed"))
        self._pending.clear()
        await self._ws.close()

    async def _recv_loop(self) -> None:
        try:
            while True:
                raw = await self._ws.recv_text()
                if raw is None:
                    break
                msg = json.loads(raw)
                mtype = msg.get("type")
                if mtype in ("success", "error") and "id" in msg:
                    fut = self._pending.pop(int(msg["id"]), None)
                    if fut is not None and not fut.done():
                        if mtype == "success":
                            fut.set_result(msg.get("result") or {})
                        else:
                            fut.set_exception(
                                WebDriverBiDiError(str(msg.get("error", "error")), str(msg.get("message", "")))
                            )
                elif mtype == "event":
                    method = str(msg.get("method", ""))
                    for cb in (*self._listeners.get(method, ()), *self._listeners.get("*", ())):
                        asyncio.create_task(cb(msg))
        except (asyncio.CancelledError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass

    async def send(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._cmd_id += 1
        cid = self._cmd_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._pending[cid] = fut
        await self._ws.send_text(json.dumps({"id": cid, "method": method, "params": params or {}}, separators=(",", ":")))
        try:
            return await asyncio.wait_for(fut, timeout=self.timeout)
        finally:
            self._pending.pop(cid, None)

    async def session_new(self, capabilities: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        caps = capabilities or {"alwaysMatch": {"acceptInsecureCerts": False}}
        res = await self.send("session.new", {"capabilities": caps})
        self.session_id = str(res.get("sessionId", ""))
        return res

    async def session_end(self) -> Dict[str, Any]:
        res = await self.send("session.end", {})
        self.session_id = None
        return res

    async def subscribe(
        self,
        events: Sequence[str] = DEFAULT_BIDI_EVENTS,
        contexts: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"events": list(events)}
        if contexts:
            params["contexts"] = list(contexts)
        return await self.send("session.subscribe", params)

    async def get_tree(self, *, max_depth: Optional[int] = None) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {}
        if max_depth is not None:
            params["maxDepth"] = int(max_depth)
        res = await self.send("browsingContext.getTree", params)
        return list(res.get("contexts") or [])

    async def create_context(self, kind: str = "tab") -> str:
        res = await self.send("browsingContext.create", {"type": kind})
        return str(res["context"])

    async def navigate(
        self, context: str, url: str, *, wait: str = "complete", allow_local_dev: bool = False
    ) -> Dict[str, Any]:
        safe_url = guard_browser_url(url, allow_local_dev=allow_local_dev)
        return await self.send(
            "browsingContext.navigate",
            {"context": context, "url": safe_url, "wait": wait},
        )

    async def capture_screenshot(self, context: str, *, origin: str = "viewport") -> str:
        res = await self.send(
            "browsingContext.captureScreenshot",
            {"context": context, "origin": origin},
        )
        return str(res.get("data", ""))

    async def add_network_intercept(
        self,
        phases: Sequence[str],
        *,
        url_patterns: Optional[List[Dict[str, Any]]] = None,
        contexts: Optional[Sequence[str]] = None,
    ) -> str:
        params: Dict[str, Any] = {"phases": list(phases)}
        if url_patterns is not None:
            params["urlPatterns"] = list(url_patterns)
        if contexts is not None:
            params["contexts"] = list(contexts)
        res = await self.send("network.addIntercept", params)
        return str(res["intercept"])

    async def remove_network_intercept(self, intercept_id: str) -> Dict[str, Any]:
        return await self.send("network.removeIntercept", {"intercept": intercept_id})

    async def provide_network_response(
        self,
        request_id: str,
        *,
        status_code: int = 200,
        reason_phrase: str = "OK",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "request": request_id,
            "statusCode": int(status_code),
            "reasonPhrase": str(reason_phrase),
        }
        if headers is not None:
            params["headers"] = [
                {"name": str(k), "value": {"type": "string", "value": str(v)}}
                for k, v in headers.items()
            ]
        if body is not None:
            params["body"] = {"type": "string", "value": body}
        return await self.send("network.provideResponse", params)

    async def continue_network_request(
        self,
        request_id: str,
        *,
        url: Optional[str] = None,
        method: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"request": request_id}
        if url is not None:
            params["url"] = url
        if method is not None:
            params["method"] = method
        if headers is not None:
            params["headers"] = [
                {"name": str(k), "value": {"type": "string", "value": str(v)}}
                for k, v in headers.items()
            ]
        return await self.send("network.continueRequest", params)

    async def extract_semantic_dom(self, context: str, *, max_nodes: int = 120) -> Dict[str, Any]:
        """Captures a compressed semantic viewport snapshot including open Shadow DOM nodes."""
        limit = max(1, int(max_nodes))
        fn = """(maxNodes) => {
            const vw = Math.round(window.innerWidth || document.documentElement.clientWidth || 0);
            const vh = Math.round(window.innerHeight || document.documentElement.clientHeight || 0);
            const sx = Math.round(window.scrollX || window.pageXOffset || 0);
            const sy = Math.round(window.scrollY || window.pageYOffset || 0);
            const INTERACTIVE_TAGS = new Set([
                'a', 'button', 'input', 'select', 'textarea', 'summary', 'details', 'option', 'label'
            ]);
            const INTERACTIVE_ROLES = new Set([
                'button', 'link', 'textbox', 'checkbox', 'radio', 'combobox', 'listbox',
                'option', 'menuitem', 'tab', 'switch', 'searchbox', 'slider', 'spinbutton'
            ]);
            const SEMANTIC_TAGS = new Set([
                'a', 'button', 'input', 'select', 'textarea', 'summary', 'details', 'option', 'label',
                'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'nav', 'main', 'form', 'dialog'
            ]);
            const SEMANTIC_ROLES = new Set([
                ...INTERACTIVE_ROLES, 'heading', 'navigation', 'main', 'form', 'dialog', 'alert', 'status', 'img'
            ]);

            function escIdent(s) {
                if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
                    return CSS.escape(s);
                }
                return String(s).replace(/([^a-zA-Z0-9_-])/g, '\\\\$1');
            }

            function escAttr(s) {
                return String(s).replace(/\\\\/g, '\\\\\\\\').replace(/"/g, '\\\\"');
            }

            function buildSelector(el) {
                const tag = (el.tagName || '').toLowerCase();
                if (el.id) {
                    return '#' + escIdent(el.id);
                }
                const nameAttr = el.getAttribute ? el.getAttribute('name') : null;
                if (nameAttr) {
                    return tag + '[name="' + escAttr(nameAttr) + '"]';
                }
                const parts = [];
                let cur = el;
                while (cur && cur.nodeType === 1 && parts.length < 4) {
                    const ctag = (cur.tagName || '').toLowerCase();
                    if (cur.id) {
                        parts.unshift('#' + escIdent(cur.id));
                        break;
                    }
                    let seg = ctag;
                    const parent = cur.parentElement;
                    if (parent) {
                        const siblings = Array.from(parent.children).filter(
                            (c) => (c.tagName || '').toLowerCase() === ctag
                        );
                        if (siblings.length > 1) {
                            seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
                        }
                    }
                    parts.unshift(seg);
                    cur = parent;
                }
                return parts.join(' > ');
            }

            function isVisible(el, r) {
                if (!r || r.width <= 0 || r.height <= 0) return false;
                if (r.bottom <= 0 || r.right <= 0 || r.top >= vh || r.left >= vw) return false;
                try {
                    const st = window.getComputedStyle(el);
                    if (!st) return false;
                    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) {
                        return false;
                    }
                } catch (_) {}
                return true;
            }

            const nodes = [];
            function walk(root, framePath) {
                if (!root || nodes.length >= maxNodes) return;
                const children = root.children || [];
                for (let i = 0; i < children.length; i++) {
                    if (nodes.length >= maxNodes) return;
                    const el = children[i];
                    if (!el || el.nodeType !== 1) continue;
                    const tag = (el.tagName || '').toLowerCase();
                    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template') {
                        continue;
                    }

                    const role = (el.getAttribute && el.getAttribute('role') || '').trim().toLowerCase();
                    const ariaLabel = (el.getAttribute && el.getAttribute('aria-label') || '').trim();
                    const typeAttr = (el.getAttribute && el.getAttribute('type') || '').trim().toLowerCase();
                    const isPassword = tag === 'input' && typeAttr === 'password';
                    const nameAttr = (el.getAttribute && el.getAttribute('name') || '').trim();
                    const placeholder = (el.getAttribute && el.getAttribute('placeholder') || '').trim();
                    const href = tag === 'a' ? (el.getAttribute('href') || '').trim().slice(0, 256) : '';
                    const disabled = Boolean(
                        el.disabled || (el.getAttribute && el.getAttribute('aria-disabled') === 'true')
                    );
                    const tabIndex = el.getAttribute ? el.getAttribute('tabindex') : null;
                    const hasTabIndex = tabIndex !== null && tabIndex !== '' && Number(tabIndex) >= 0;
                    const isEditable = el.getAttribute && el.getAttribute('contenteditable') === 'true';
                    const hasOnClick = typeof el.onclick === 'function' || (el.hasAttribute && el.hasAttribute('onclick'));
                    const isSemantic = SEMANTIC_TAGS.has(tag) || SEMANTIC_ROLES.has(role) || Boolean(ariaLabel) || hasTabIndex || isEditable || hasOnClick;

                    if (isSemantic && el.getBoundingClientRect) {
                        const r = el.getBoundingClientRect();
                        if (isVisible(el, r)) {
                            const interactable = !disabled && (
                                INTERACTIVE_TAGS.has(tag) ||
                                INTERACTIVE_ROLES.has(role) ||
                                hasTabIndex ||
                                isEditable ||
                                hasOnClick
                            );
                            let value = '';
                            if (isPassword) {
                                value = '[REDACTED]';
                            } else if (tag === 'input' || tag === 'textarea' || tag === 'select') {
                                value = String(el.value ?? '').slice(0, 256);
                            }
                            const text = isPassword
                                ? ''
                                : String(el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 160);
                            nodes.push({
                                selector: buildSelector(el),
                                tag,
                                role: role || '',
                                id: el.id || '',
                                name: nameAttr,
                                type: typeAttr,
                                text,
                                value,
                                ariaLabel,
                                placeholder,
                                href,
                                disabled,
                                visible: true,
                                interactable,
                                rect: {
                                    x: Math.round(r.x),
                                    y: Math.round(r.y),
                                    w: Math.round(r.width),
                                    h: Math.round(r.height)
                                },
                                framePath
                            });
                        }
                    }

                    if (el.shadowRoot) {
                        walk(el.shadowRoot, framePath + '::shadow');
                    }
                    walk(el, framePath);
                }
            }

            if (document.body) {
                walk(document.body, 'top');
            }
            return JSON.stringify({
                url: String(window.location && window.location.href || ''),
                title: String(document.title || ''),
                viewport: { width: vw, height: vh, scrollX: sx, scrollY: sy },
                nodes
            });
        }"""
        res = await self.call_function(
            context,
            fn,
            [{"type": "number", "value": limit}],
            await_promise=False,
        )
        raw_val = (res.get("result") or {}).get("value")
        if isinstance(raw_val, str):
            payload = json.loads(raw_val)
        else:
            decoded = _decode_bidi_remote_value(res.get("result"))
            payload = decoded if isinstance(decoded, dict) else {}

        vp = payload.get("viewport") if isinstance(payload.get("viewport"), dict) else {}
        raw_nodes = payload.get("nodes") if isinstance(payload.get("nodes"), list) else []
        nodes: List[Dict[str, Any]] = []
        for node in raw_nodes[:limit]:
            if not isinstance(node, dict):
                continue
            item = dict(node)
            if str(item.get("tag", "")).lower() == "input" and str(item.get("type", "")).lower() == "password":
                item["value"] = "[REDACTED]"
            nodes.append(item)

        return {
            "url": str(payload.get("url", "")),
            "title": str(payload.get("title", "")),
            "viewport": {
                "width": int(vp.get("width", 0)),
                "height": int(vp.get("height", 0)),
                "scrollX": int(vp.get("scrollX", 0)),
                "scrollY": int(vp.get("scrollY", 0)),
            },
            "nodes": nodes,
        }

    async def evaluate(
        self, context: str, expression: str, *, await_promise: bool = True, sandbox: Optional[str] = None
    ) -> Dict[str, Any]:
        target: Dict[str, Any] = {"context": context}
        if sandbox:
            target["sandbox"] = sandbox
        return await self.send(
            "script.evaluate",
            {"expression": expression, "target": target, "awaitPromise": bool(await_promise)},
        )

    async def call_function(
        self,
        context: str,
        function_declaration: str,
        arguments: Optional[List[Dict[str, Any]]] = None,
        *,
        await_promise: bool = True,
        sandbox: Optional[str] = None,
    ) -> Dict[str, Any]:
        target: Dict[str, Any] = {"context": context}
        if sandbox:
            target["sandbox"] = sandbox
        return await self.send(
            "script.callFunction",
            {
                "functionDeclaration": function_declaration,
                "target": target,
                "arguments": arguments or [],
                "awaitPromise": bool(await_promise),
            },
        )

    async def query_shadow_and_iframes(self, context: str, css_selector: str) -> Dict[str, Any]:
        fn = """(selector) => {
            const hits = [];
            function walk(root, framePath) {
                if (!root) return;
                try {
                    const matched = root.querySelectorAll(selector);
                    for (const el of matched) {
                        const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {x:0,y:0,width:0,height:0};
                        hits.push({
                            framePath,
                            tag: el.tagName ? el.tagName.toLowerCase() : '',
                            id: el.id || null,
                            text: (el.innerText || el.textContent || '').trim().slice(0, 256),
                            rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) }
                        });
                        if (hits.length >= 128) return;
                    }
                    const all = root.querySelectorAll('*');
                    for (const node of all) {
                        if (node.shadowRoot) walk(node.shadowRoot, framePath + '::shadow');
                        if (node.tagName === 'IFRAME' || node.tagName === 'FRAME') {
                            try {
                                if (node.contentDocument) walk(node.contentDocument, framePath + '>iframe');
                            } catch (_) {}
                        }
                    }
                } catch (_) {}
            }
            walk(document, 'top');
            return JSON.stringify(hits);
        }"""
        res = await self.call_function(
            context, fn, [{"type": "string", "value": css_selector}], await_promise=False
        )
        raw = ((res.get("result") or {}).get("value")) or "[]"
        return {"selector": css_selector, "matches": json.loads(raw)}

    async def query_deep_browsing_contexts(self, css_selector: str) -> Dict[str, Any]:
        """Recursively walks browsingContext.getTree() (incl. OOPIFs) and queries shadow/iframe DOM."""
        tree = await self.get_tree()
        ctx_ids: List[str] = []

        def _collect(nodes: Sequence[Dict[str, Any]]) -> None:
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                cid = node.get("context")
                if cid is not None:
                    cid_str = str(cid)
                    if cid_str and cid_str not in ctx_ids:
                        ctx_ids.append(cid_str)
                children = node.get("children")
                if isinstance(children, list) and children:
                    _collect(children)

        _collect(tree)
        all_hits: List[Dict[str, Any]] = []
        for ctx_id in ctx_ids:
            try:
                res = await self.query_shadow_and_iframes(ctx_id, css_selector)
            except WebDriverBiDiError:
                continue
            for match in res.get("matches") or []:
                hit = dict(match) if isinstance(match, dict) else {"value": match}
                hit["contextId"] = ctx_id
                all_hits.append(hit)
        return {
            "selector": css_selector,
            "contexts_scanned": len(ctx_ids),
            "matches": all_hits,
        }

    async def draw_canvas_path(
        self,
        context: str,
        canvas_selector: str,
        rel_points: Sequence[tuple[float, float]],
        *,
        steps_per_segment: int = 8,
    ) -> Dict[str, Any]:
        """Draws a continuous pointer stroke across a canvas element via BiDi input.performActions."""
        if len(rel_points) < 2:
            raise ValueError("draw_canvas_path requires at least 2 points")

        rect_fn = """(selector) => {
            const el = document.querySelector(selector);
            if (!el || !el.getBoundingClientRect) return null;
            const r = el.getBoundingClientRect();
            return JSON.stringify({ left: r.left, top: r.top, width: r.width, height: r.height });
        }"""
        rect_res = await self.call_function(
            context,
            rect_fn,
            [{"type": "string", "value": canvas_selector}],
            await_promise=False,
        )
        raw_rect = (rect_res.get("result") or {}).get("value")
        if not raw_rect or not isinstance(raw_rect, str):
            raise ValueError(f"Canvas element not found for selector: {canvas_selector!r}")
        rect = json.loads(raw_rect)
        left = float(rect.get("left", 0.0))
        top = float(rect.get("top", 0.0))
        width = float(rect.get("width", 0.0))
        height = float(rect.get("height", 0.0))

        abs_points: List[tuple[int, int]] = []
        for rx, ry in rel_points:
            fx, fy = float(rx), float(ry)
            if 0.0 <= fx <= 1.0 and 0.0 <= fy <= 1.0:
                vx = left + fx * width
                vy = top + fy * height
            else:
                vx = left + fx
                vy = top + fy
            abs_points.append((max(0, int(round(vx))), max(0, int(round(vy)))))

        steps = max(4, int(steps_per_segment))
        start_x, start_y = abs_points[0]
        seq: List[Dict[str, Any]] = [
            {"type": "pointerMove", "x": start_x, "y": start_y, "duration": 10, "origin": "viewport"},
            {"type": "pointerDown", "button": 0},
        ]
        stroke_count = 0
        for idx in range(len(abs_points) - 1):
            x0, y0 = abs_points[idx]
            x1, y1 = abs_points[idx + 1]
            pts = cubic_bezier_points(x0, y0, x1, y1, steps=steps, jitter_px=0.5)
            for px, py in pts:
                seq.append({"type": "pointerMove", "x": px, "y": py, "duration": 12, "origin": "viewport"})
                stroke_count += 1
        seq.append({"type": "pointerUp", "button": 0})

        res = await self.send(
            "input.performActions",
            {
                "context": context,
                "actions": [
                    {
                        "type": "pointer",
                        "id": "hgb_mouse",
                        "parameters": {"pointerType": "mouse"},
                        "actions": seq,
                    }
                ],
            },
        )
        end_x, end_y = abs_points[-1]
        self._cursor_xy = (float(end_x), float(end_y))
        return {
            "canvas_selector": canvas_selector,
            "points": len(abs_points),
            "stroke_steps": stroke_count,
            "end_xy": [end_x, end_y],
            "result": res,
        }

    async def read_canvas_pixel(
        self, context: str, canvas_selector: str, x: int, y: int
    ) -> Dict[str, Any]:
        """Reads [r, g, b, a] at (x, y) from a 2D canvas element."""
        fn = """(selector, px, py) => {
            const el = document.querySelector(selector);
            if (!el || typeof el.getContext !== 'function') return null;
            const ctx = el.getContext('2d');
            if (!ctx) return null;
            const d = ctx.getImageData(px, py, 1, 1).data;
            return JSON.stringify([d[0], d[1], d[2], d[3]]);
        }"""
        res = await self.call_function(
            context,
            fn,
            [
                {"type": "string", "value": canvas_selector},
                {"type": "number", "value": int(x)},
                {"type": "number", "value": int(y)},
            ],
            await_promise=False,
        )
        raw = (res.get("result") or {}).get("value")
        if not raw or not isinstance(raw, str):
            raise ValueError(f"2D canvas not found for selector: {canvas_selector!r}")
        rgba = [int(v) for v in json.loads(raw)]
        return {"x": int(x), "y": int(y), "rgba": rgba}

    async def snapshot_canvas_data_url(
        self,
        context: str,
        canvas_selector: str,
        *,
        mime: str = "image/png",
        max_bytes: int = 2 * 1024 * 1024,
    ) -> str:
        """Captures canvas.toDataURL(mime) enforcing non-empty and max_bytes bounds."""
        fn = """(selector, mimeType) => {
            const el = document.querySelector(selector);
            if (!el || typeof el.toDataURL !== 'function') return '';
            return el.toDataURL(mimeType);
        }"""
        res = await self.call_function(
            context,
            fn,
            [
                {"type": "string", "value": canvas_selector},
                {"type": "string", "value": mime},
            ],
            await_promise=False,
        )
        data_url = (res.get("result") or {}).get("value")
        if not isinstance(data_url, str) or not data_url:
            raise ValueError(f"Canvas snapshot returned empty data URL for {canvas_selector!r}")
        if len(data_url.encode("utf-8")) > int(max_bytes):
            raise ValueError(
                f"Canvas snapshot exceeds max_bytes={max_bytes} ({len(data_url.encode('utf-8'))} bytes)"
            )
        return data_url

    async def install_page_telemetry_preload(
        self,
        context: Optional[str] = None,
        *,
        channel: str = "hgb_telemetry",
    ) -> Dict[str, Any]:
        """Installs a lightweight BiDi preload script emitting ws_frame and layout_thrash telemetry."""
        fn = """(send) => {
            try {
                if (window.__HGB_BIDI_TELEMETRY_INSTALLED__) return;
                window.__HGB_BIDI_TELEMETRY_INSTALLED__ = true;

                const MAX_PREVIEW = 256;
                const MAX_WS_PER_SEC = 30;
                let wsWindowStart = Date.now();
                let wsWindowCount = 0;

                function emit(payload) {
                    try {
                        if (typeof send === 'function') send(payload);
                    } catch (_) {}
                }

                function wsAllow() {
                    const now = Date.now();
                    if (now - wsWindowStart >= 1000) {
                        wsWindowStart = now;
                        wsWindowCount = 0;
                    }
                    if (wsWindowCount >= MAX_WS_PER_SEC) return false;
                    wsWindowCount += 1;
                    return true;
                }

                function summarizePayload(data) {
                    if (typeof data === 'string') {
                        return { byte_length: data.length, preview: data.slice(0, MAX_PREVIEW) };
                    }
                    if (data && typeof data.byteLength === 'number') {
                        let preview = '[binary]';
                        try {
                            const bytes = data instanceof ArrayBuffer
                                ? new Uint8Array(data, 0, Math.min(MAX_PREVIEW, data.byteLength))
                                : new Uint8Array(data.buffer, data.byteOffset || 0, Math.min(MAX_PREVIEW, data.byteLength));
                            preview = new TextDecoder('utf-8', { fatal: false }).decode(bytes).slice(0, MAX_PREVIEW);
                        } catch (_) {}
                        return { byte_length: data.byteLength, preview };
                    }
                    if (data && typeof data.size === 'number') {
                        return { byte_length: data.size, preview: '[Blob]' };
                    }
                    const s = String(data);
                    return { byte_length: s.length, preview: s.slice(0, MAX_PREVIEW) };
                }

                if (typeof window.WebSocket === 'function' && !window.WebSocket.__hgb_wrapped__) {
                    const OrigWS = window.WebSocket;
                    function WrappedWebSocket(url, protocols) {
                        const ws = arguments.length >= 2 ? new OrigWS(url, protocols) : new OrigWS(url);
                        const wsUrl = String(url || '');
                        const origSend = ws.send;
                        ws.send = function(data) {
                            if (wsAllow()) {
                                const info = summarizePayload(data);
                                emit({
                                    kind: 'ws_frame',
                                    direction: 'out',
                                    url: wsUrl,
                                    byte_length: info.byte_length,
                                    preview: info.preview,
                                    ts_ms: Date.now()
                                });
                            }
                            return origSend.apply(this, arguments);
                        };
                        try {
                            ws.addEventListener('message', (ev) => {
                                if (!wsAllow()) return;
                                const info = summarizePayload(ev ? ev.data : '');
                                emit({
                                    kind: 'ws_frame',
                                    direction: 'in',
                                    url: wsUrl,
                                    byte_length: info.byte_length,
                                    preview: info.preview,
                                    ts_ms: Date.now()
                                });
                            });
                        } catch (_) {}
                        return ws;
                    }
                    WrappedWebSocket.prototype = OrigWS.prototype;
                    try { Object.setPrototypeOf(WrappedWebSocket, OrigWS); } catch (_) {}
                    for (const k of ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED']) {
                        try {
                            Object.defineProperty(WrappedWebSocket, k, {
                                value: OrigWS[k],
                                enumerable: true,
                                configurable: false,
                                writable: false
                            });
                        } catch (_) {}
                    }
                    WrappedWebSocket.__hgb_wrapped__ = true;
                    window.WebSocket = WrappedWebSocket;
                }

                let clsTotal = 0;
                let clsBursts = 0;
                if (typeof PerformanceObserver === 'function') {
                    try {
                        const po = new PerformanceObserver((list) => {
                            let lastVal = 0;
                            for (const entry of list.getEntries()) {
                                if (!entry.hadRecentInput && typeof entry.value === 'number') {
                                    clsTotal += entry.value;
                                    clsBursts += 1;
                                    lastVal = entry.value;
                                }
                            }
                            if (lastVal > 0) {
                                emit({
                                    kind: 'layout_thrash',
                                    subtype: 'layout_shift',
                                    cls_total: clsTotal,
                                    burst_count: clsBursts,
                                    last_value: lastVal,
                                    ts_ms: Date.now()
                                });
                            }
                        });
                        po.observe({ type: 'layout-shift', buffered: true });
                    } catch (_) {}
                }

                if (typeof requestAnimationFrame === 'function') {
                    let lastRaf = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();
                    let lastSpikeEmit = 0;
                    let rafActive = false;
                    const scheduleRaf = () => {
                        if (rafActive || (typeof document !== 'undefined' && document.hidden)) return;
                        rafActive = true;
                        try { requestAnimationFrame(tick); } catch (_) { rafActive = false; }
                    };
                    const tick = (ts) => {
                        rafActive = false;
                        if (typeof document !== 'undefined' && document.hidden) return;
                        const now = typeof ts === 'number' ? ts : Date.now();
                        const gap = now - lastRaf;
                        lastRaf = now;
                        const wallNow = Date.now();
                        if (gap > 50 && wallNow - lastSpikeEmit >= 250) {
                            lastSpikeEmit = wallNow;
                            emit({
                                kind: 'layout_thrash',
                                subtype: 'frame_gap',
                                gap_ms: Math.round(gap),
                                ts_ms: wallNow
                            });
                        }
                        scheduleRaf();
                    };
                    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
                        document.addEventListener('visibilitychange', () => {
                            if (!document.hidden) {
                                lastRaf = typeof performance !== 'undefined' && performance.now ? performance.now() : Date.now();
                                scheduleRaf();
                            }
                        });
                    }
                    scheduleRaf();
                }
            } catch (_) {}
        }"""
        params: Dict[str, Any] = {
            "functionDeclaration": fn,
            "arguments": [{"type": "channel", "value": {"channel": channel}}],
        }
        if context:
            params["contexts"] = [context]
        return await self.send("script.addPreloadScript", params)

    async def move_mouse_bezier(
        self, context: str, target_x: float, target_y: float, *, steps: int = 16, step_ms: int = 14
    ) -> Dict[str, Any]:
        x0, y0 = self._cursor_xy
        pts = cubic_bezier_points(x0, y0, target_x, target_y, steps=steps)
        actions = [
            {
                "type": "pointer",
                "id": "hgb_mouse",
                "parameters": {"pointerType": "mouse"},
                "actions": [
                    {
                        "type": "pointerMove",
                        "x": px,
                        "y": py,
                        "duration": max(4, int(step_ms + random.randint(-3, 4))),
                        "origin": "viewport",
                    }
                    for px, py in pts
                ],
            }
        ]
        res = await self.send("input.performActions", {"context": context, "actions": actions})
        self._cursor_xy = (float(target_x), float(target_y))
        return res

    async def drag_and_drop(
        self, context: str, src_xy: tuple[float, float], dst_xy: tuple[float, float]
    ) -> Dict[str, Any]:
        await self.move_mouse_bezier(context, src_xy[0], src_xy[1], steps=12)
        drag_pts = cubic_bezier_points(src_xy[0], src_xy[1], dst_xy[0], dst_xy[1], steps=18)
        seq: List[Dict[str, Any]] = [
            {"type": "pointerDown", "button": 0},
            {"type": "pause", "duration": 65},
        ]
        for px, py in drag_pts:
            seq.append({"type": "pointerMove", "x": px, "y": py, "duration": 16, "origin": "viewport"})
        seq.extend([{"type": "pause", "duration": 45}, {"type": "pointerUp", "button": 0}])
        res = await self.send(
            "input.performActions",
            {
                "context": context,
                "actions": [
                    {"type": "pointer", "id": "hgb_mouse", "parameters": {"pointerType": "mouse"}, "actions": seq}
                ],
            },
        )
        self._cursor_xy = (float(dst_xy[0]), float(dst_xy[1]))
        return res

    async def type_text(
        self, context: str, text: str, *, min_delay_ms: int = 25, max_delay_ms: int = 85
    ) -> Dict[str, Any]:
        seq: List[Dict[str, Any]] = []
        for ch in text:
            seq.append({"type": "keyDown", "value": ch})
            seq.append({"type": "pause", "duration": random.randint(min_delay_ms, max_delay_ms)})
            seq.append({"type": "keyUp", "value": ch})
        return await self.send(
            "input.performActions",
            {"context": context, "actions": [{"type": "key", "id": "hgb_kbd", "actions": seq}]},
        )

    async def get_cookies(self, *, domain: Optional[str] = None) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {}
        if domain:
            params["filter"] = {"domain": domain}
        res = await self.send("storage.getCookies", params)
        return list(res.get("cookies") or [])

    async def set_cookie(
        self,
        *,
        name: str,
        value: str,
        domain: str,
        path: str = "/",
        secure: bool = False,
        http_only: bool = False,
        same_site: str = "lax",
    ) -> Dict[str, Any]:
        return await self.send(
            "storage.setCookie",
            {
                "cookie": {
                    "name": name,
                    "value": {"type": "string", "value": value},
                    "domain": domain,
                    "path": path,
                    "secure": bool(secure),
                    "httpOnly": bool(http_only),
                    "sameSite": same_site,
                }
            },
        )


def _decode_bidi_remote_value(val: Any) -> Any:
    """Recursively converts a W3C BiDi RemoteValue into plain Python objects."""
    if not isinstance(val, dict):
        return val
    vtype = val.get("type")
    if vtype is None:
        return val
    if vtype in ("null", "undefined"):
        return None
    if vtype in ("string", "boolean", "number", "bigint"):
        return val.get("value")
    if vtype == "array":
        items = val.get("value")
        return [_decode_bidi_remote_value(item) for item in items] if isinstance(items, list) else []
    if vtype == "object":
        pairs = val.get("value")
        if isinstance(pairs, list):
            out: Dict[str, Any] = {}
            for entry in pairs:
                if isinstance(entry, list) and len(entry) == 2:
                    k = _decode_bidi_remote_value(entry[0])
                    out[str(k)] = _decode_bidi_remote_value(entry[1])
            return out
        return pairs if isinstance(pairs, dict) else {}
    return val.get("value", val)


class BiDiTelemetryRelay:
    """Relays WebDriver BiDi events onto a LocalIpcBus with zero-latency error normalization."""

    def __init__(self, bidi_client: WebDriverBiDiClient, ipc_bus: Any) -> None:
        self.bidi_client = bidi_client
        self.ipc_bus = ipc_bus
        self.relayed_counts: Dict[str, int] = {}
        self._attached = False
        self.attach()

    def attach(self) -> None:
        if self._attached:
            return
        self.bidi_client.on_event("*", self._handle_bidi_event)
        self._attached = True

    def _publish(self, topic: str, payload: Dict[str, Any]) -> None:
        self.relayed_counts[topic] = self.relayed_counts.get(topic, 0) + 1
        pub_ts = getattr(self.ipc_bus, "publish_threadsafe", None)
        if callable(pub_ts):
            pub_ts(topic, payload, source="bidi_relay")
            return
        pub = getattr(self.ipc_bus, "publish", None)
        if callable(pub):
            res = pub(topic, payload, source="bidi_relay")
            if asyncio.iscoroutine(res):
                try:
                    asyncio.get_running_loop().create_task(res)
                except RuntimeError:
                    pass

    async def _handle_bidi_event(self, event: Dict[str, Any]) -> None:
        method = str(event.get("method", ""))
        params = event.get("params") if isinstance(event.get("params"), dict) else {}

        if method == "log.entryAdded":
            etype = str(params.get("type", ""))
            level = str(params.get("level", "info")).lower()
            text = str(params.get("text", ""))[:2048]
            stack = params.get("stackTrace") if isinstance(params.get("stackTrace"), dict) else {}
            frames = stack.get("callFrames") if isinstance(stack.get("callFrames"), list) else []
            top = frames[0] if frames and isinstance(frames[0], dict) else {}
            has_stack_or_exc = bool(frames) or bool(params.get("stackTrace")) or bool(params.get("exception"))
            is_runtime_exc = (etype == "javascript") or (level == "error" and has_stack_or_exc)

            if is_runtime_exc:
                stack_str = "\n".join(
                    f"  at {f.get('functionName') or '<anon>'} ({f.get('url')}:{f.get('lineNumber')}:{f.get('columnNumber')})"
                    for f in frames[:12]
                    if isinstance(f, dict)
                )
                raw_source = params.get("source")
                source_url = str(
                    top.get("url")
                    or (raw_source if isinstance(raw_source, str) else "")
                    or params.get("url")
                    or ""
                )
                line = int(top["lineNumber"]) if top.get("lineNumber") is not None else 1
                col = int(top["columnNumber"]) if top.get("columnNumber") is not None else 1
                error_payload = {
                    "message": text,
                    "source_url": source_url,
                    "line": line,
                    "col": col,
                    "stack": stack_str,
                    "error_type": "runtime_error",
                    "url": source_url,
                }
                self._publish("firefox.bidi.runtime_exception", dict(error_payload))
                self._publish("browser.error", error_payload)
            else:
                self._publish(
                    "firefox.bidi.console",
                    {"level": level, "type": etype, "text": text, "params": params},
                )
            return

        static_topics = {
            "network.beforeRequestSent": "firefox.bidi.network_request",
            "network.responseCompleted": "firefox.bidi.network_response",
            "network.fetchError": "firefox.bidi.network_error",
            "browsingContext.domContentLoaded": "firefox.bidi.dom_content_loaded",
        }
        if method in static_topics:
            self._publish(static_topics[method], params)
            return

        if method == "script.message":
            data = _decode_bidi_remote_value(params.get("data"))
            kind = str(data.get("kind", "")) if isinstance(data, dict) else ""
            if kind == "ws_frame":
                self._publish("firefox.bidi.ws_frame", data)
            elif kind == "layout_thrash":
                self._publish("firefox.bidi.layout_thrash", data)
            else:
                self._publish(
                    "firefox.bidi.script_message",
                    {"channel": params.get("channel"), "data": data},
                )
            return

        sanitized = re.sub(r"[^a-zA-Z0-9._-]+", "_", method).strip("._") or "unknown"
        self._publish(f"firefox.bidi.{sanitized}", params)


def measure_pgid_rss_mb(pgid: int) -> float:
    """Sums PSS (MiB, falling back to VmRSS) across every Linux process belonging to `pgid`."""
    total_kb = 0
    proc_root = Path("/proc")
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat_txt = (entry / "stat").read_text(encoding="ascii", errors="ignore")
                rparen = stat_txt.rfind(")")
                if rparen < 0:
                    continue
                fields = stat_txt[rparen + 2 :].split()
                if len(fields) < 3 or int(fields[2]) != pgid:
                    continue
                pid_kb: Optional[int] = None
                try:
                    for line in (entry / "smaps_rollup").read_text(encoding="ascii", errors="ignore").splitlines():
                        if line.startswith("Pss:"):
                            pid_kb = int(line.split()[1])
                            break
                except (OSError, ValueError, IndexError):
                    pid_kb = None
                if pid_kb is None:
                    for line in (entry / "status").read_text(encoding="ascii", errors="ignore").splitlines():
                        if line.startswith("VmRSS:"):
                            pid_kb = int(line.split()[1])
                            break
                if pid_kb is not None:
                    total_kb += pid_kb
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return 0.0
    return total_kb / 1024.0


@dataclass
class FirefoxSupervisorConfig:
    profile_name: str = "default"
    profile_dir: Optional[Path] = None
    headless: bool = True
    marionette_port: int = 2828
    remote_debugging_port: int = 9222
    debugger_server_port: int = 0
    allow_chrome_debugger: bool = False
    max_rss_mb: int = 1200
    poll_interval_s: float = 5.0
    max_backoff_s: float = 30.0
    firefox_binary: Optional[str] = None
    extra_prefs: Dict[str, Any] = field(default_factory=dict)


class FirefoxSessionSupervisor:
    """Launches & supervises Firefox with isolated POSIX profile, low-RAM prefs, PGID reaping, and RSS cap."""

    def __init__(
        self,
        config: Optional[FirefoxSupervisorConfig] = None,
        *,
        on_restart: Optional[Callable[[], Awaitable[None]]] = None,
    ) -> None:
        self.config = config or FirefoxSupervisorConfig()
        self.on_restart = on_restart
        if self.config.profile_dir is not None:
            self.profile_dir = Path(self.config.profile_dir)
            assert_posix_storage(self.profile_dir, "Firefox profile")
            self.profile_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.profile_dir, 0o700)
        else:
            self.profile_dir = resolve_firefox_profile_dir(self.config.profile_name)
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._pgid: Optional[int] = None
        self._stop = asyncio.Event()
        self._watchdog_task: Optional[asyncio.Task[None]] = None
        self.restart_count = 0

    def _find_firefox_binary(self) -> str:
        if self.config.firefox_binary:
            return self.config.firefox_binary
        found = shutil.which("firefox") or shutil.which("firefox-esr")
        if not found:
            raise FileNotFoundError("Mozilla Firefox binary not found on PATH")
        return found

    def write_user_js(self) -> Path:
        prefs: Dict[str, Any] = {
            "marionette.port": self.config.marionette_port,
            "remote.active-protocols": 3,
            "devtools.debugger.remote-enabled": True,
            "devtools.debugger.force-local": True,
            "devtools.debugger.prompt-connection": False,
            "devtools.chrome.enabled": bool(self.config.allow_chrome_debugger),
            "dom.min_background_timeout_value": 250,
            "dom.timeout.enable_budget_timer_throttling": True,
            "network.websocket.max-connections": 200,
            "browser.tabs.remote.autostart": True,
            "dom.ipc.processCount": 2,
            "dom.ipc.processCount.webIsolated": 1,
            "browser.cache.disk.enable": False,
            "browser.cache.memory.enable": True,
            "browser.cache.memory.capacity": 65536,
            "browser.sessionstore.interval": 60000,
            "browser.shell.checkDefaultBrowser": False,
            "browser.startup.homepage_override.mstone": "ignore",
            "toolkit.telemetry.enabled": False,
            "datareporting.healthreport.uploadEnabled": False,
            "app.update.auto": False,
            "extensions.autoDisableScopes": 0,
            "privacy.userContext.enabled": True,
        }
        prefs.update(self.config.extra_prefs)
        lines = ["// Auto-generated by Hagibis FirefoxSessionSupervisor"]
        for k, v in sorted(prefs.items()):
            lines.append(f"user_pref({json.dumps(k)}, {json.dumps(v)});")
        user_js = self.profile_dir / "user.js"
        user_js.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return user_js

    def build_firefox_launch_command(self) -> List[str]:
        ff = self._find_firefox_binary()
        cmd = [
            ff,
            "--no-remote",
            "--profile",
            str(self.profile_dir),
            "--marionette",
        ]
        if self.config.remote_debugging_port > 0:
            cmd.extend(["--remote-debugging-port", str(self.config.remote_debugging_port)])
        if self.config.debugger_server_port > 0:
            cmd.extend(["--start-debugger-server", f"127.0.0.1:{self.config.debugger_server_port}"])
        if self.config.headless:
            cmd.append("--headless")
        cmd.append("about:blank")
        return cmd

    async def start(self) -> int:
        self.write_user_js()
        cmd = self.build_firefox_launch_command()

        env = dict(os.environ)
        env["MOZ_HEADLESS"] = "1" if self.config.headless else "0"
        env["MOZ_DISABLE_CONTENT_SANDBOX"] = "0"
        env["MOZ_CRASHREPORTER_DISABLE"] = "1"

        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._pgid = os.getpgid(self._proc.pid)
        ports = [self.config.marionette_port]
        if self.config.remote_debugging_port > 0:
            ports.append(self.config.remote_debugging_port)
        if self.config.debugger_server_port > 0:
            ports.append(self.config.debugger_server_port)
        await self._wait_for_ports(ports, timeout=20.0)
        LOGGER.info(
            "Firefox started pid=%d pgid=%d headless=%s ports=%s",
            self._proc.pid,
            self._pgid,
            self.config.headless,
            ports,
        )
        return self._proc.pid

    async def _wait_for_ports(self, ports: Sequence[int], timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                raise RuntimeError(f"Firefox exited prematurely with rc={self._proc.returncode}")
            ok = True
            for port in ports:
                try:
                    _r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=0.5)
                    w.close()
                    await w.wait_closed()
                except OSError:
                    ok = False
                    break
            if ok:
                return
            await asyncio.sleep(0.25)
        raise TimeoutError(f"Firefox ports {list(ports)} did not open within {timeout:.1f}s")

    async def stop(self, grace_s: float = 4.0) -> None:
        proc, pgid = self._proc, self._pgid
        self._proc, self._pgid = None, None
        if proc is None:
            return
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + grace_s
        while proc.poll() is None and time.monotonic() < deadline:
            await asyncio.sleep(0.1)
        if proc.poll() is None and pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            await asyncio.to_thread(proc.wait, 3.0)
        except subprocess.TimeoutExpired:
            pass

    def current_rss_mb(self) -> float:
        return measure_pgid_rss_mb(self._pgid) if self._pgid is not None else 0.0

    def start_watchdog(self) -> asyncio.Task[None]:
        self._stop.clear()
        self._watchdog_task = asyncio.create_task(self._watchdog_loop())
        return self._watchdog_task

    async def shutdown(self) -> None:
        self._stop.set()
        if self._watchdog_task is not None:
            self._watchdog_task.cancel()
            await asyncio.gather(self._watchdog_task, return_exceptions=True)
            self._watchdog_task = None
        await self.stop()

    async def _watchdog_loop(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            await asyncio.sleep(self.config.poll_interval_s)
            if self._stop.is_set():
                break
            crashed = self._proc is None or self._proc.poll() is not None
            rss_mb = 0.0 if crashed else await asyncio.to_thread(self.current_rss_mb)
            rss_exceeded = rss_mb > float(self.config.max_rss_mb)

            if not crashed and not rss_exceeded:
                backoff = 1.0
                continue

            reason = "process exited" if crashed else f"PGID RSS {rss_mb:.1f} MiB > {self.config.max_rss_mb} MiB"
            LOGGER.warning("Recycling Firefox supervisor (%s); backoff=%.1fs", reason, backoff)
            await self.stop()
            await asyncio.sleep(backoff)
            try:
                await self.start()
                self.restart_count += 1
                backoff = 1.0
                if self.on_restart is not None:
                    await self.on_restart()
            except Exception as exc:
                LOGGER.error("Firefox restart failed: %s", exc)
                backoff = min(backoff * 2.0, self.config.max_backoff_s)


class GeckodriverError(RuntimeError):
    def __init__(self, error: str, message: str) -> None:
        super().__init__(f"Geckodriver {error}: {message}")
        self.error = error
        self.message = message


class GeckodriverClient:
    """Zero-dependency loopback-only W3C WebDriver HTTP client and optional geckodriver supervisor."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 4444,
        *,
        binary: Optional[str] = None,
        timeout: float = 15.0,
    ) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError(f"GeckodriverClient restricted to loopback host, got {host!r}")
        self.host = host
        self.port = int(port)
        self.binary = binary
        self.timeout = float(timeout)
        self.session_id: Optional[str] = None
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._pgid: Optional[int] = None

    def _find_binary(self) -> str:
        if self.binary:
            return self.binary
        found = shutil.which("geckodriver")
        if not found:
            raise FileNotFoundError("geckodriver binary not found on PATH")
        return found

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            body_bytes: Optional[bytes] = None
            headers = {"Accept": "application/json"}
            if payload is not None:
                body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                headers["Content-Type"] = "application/json; charset=utf-8"
            conn.request(method, path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status_code = resp.status
        finally:
            conn.close()

        text = raw.decode("utf-8", errors="replace").strip()
        data: Dict[str, Any] = json.loads(text) if text else {}
        if not isinstance(data, dict):
            data = {"value": data}
        value = data.get("value")
        if status_code >= 400:
            if isinstance(value, dict) and "error" in value:
                raise GeckodriverError(str(value.get("error", "error")), str(value.get("message", "")))
            raise GeckodriverError(f"http_{status_code}", text[:512])
        if isinstance(value, dict) and "error" in value:
            raise GeckodriverError(str(value.get("error", "error")), str(value.get("message", "")))
        return data

    def start_process(self, *, marionette_port: Optional[int] = None) -> int:
        exe = self._find_binary()
        cmd = [exe, "--host", self.host, "--port", str(self.port)]
        if marionette_port is not None:
            cmd.extend(["--connect-existing", "--marionette-port", str(int(marionette_port))])
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._pgid = os.getpgid(self._proc.pid)

        deadline = time.monotonic() + self.timeout
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                rc = self._proc.returncode
                self._proc = None
                self._pgid = None
                raise RuntimeError(f"geckodriver exited prematurely with rc={rc}")
            try:
                self.status()
                return self._proc.pid
            except (OSError, http.client.HTTPException, GeckodriverError, json.JSONDecodeError) as exc:
                last_err = exc
                time.sleep(0.15)
        self.stop()
        raise TimeoutError(
            f"geckodriver /status did not respond on {self.host}:{self.port} within {self.timeout:.1f}s ({last_err})"
        )

    def status(self) -> Dict[str, Any]:
        return self._request("GET", "/status")

    def new_session(self, capabilities: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        caps = capabilities if capabilities is not None else {"alwaysMatch": {}}
        res = self._request("POST", "/session", {"capabilities": caps})
        val = res.get("value")
        sid = val.get("sessionId") if isinstance(val, dict) else None
        if not sid:
            sid = res.get("sessionId")
        self.session_id = str(sid) if sid else None
        return res

    def delete_session(self) -> Dict[str, Any]:
        if not self.session_id:
            raise GeckodriverError("invalid_session_id", "No active geckodriver session")
        sid = self.session_id
        try:
            return self._request("DELETE", f"/session/{sid}")
        finally:
            self.session_id = None

    def stop(self, grace_s: float = 3.0) -> None:
        proc, pgid = self._proc, self._pgid
        self._proc, self._pgid = None, None
        self.session_id = None
        if proc is None:
            return
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + grace_s
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if proc.poll() is None and pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            pass
