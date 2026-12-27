#!/usr/bin/env python3
"""Comprehensive Integration & Adversarial Test Suite for Hagibis-Firefox Symbiosis.

Compatible with BOTH `python3 -m unittest tests/test_firefox_bridge.py -v` AND `pytest`.
Pure Python 3.12 stdlib only — exercises real classes from `bridge/` over live loopback
TCP, RFC 6455 WebSocket, Linux AF_UNIX, Native Messaging stdio, plus a live headless
Mozilla Firefox 159.0.1 Marionette v3 smoke test.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import io
import json
import os
import secrets
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import EXTENSION_ID, NATIVE_HOST_NAME  # noqa: E402
from bridge.build_firefox_extension import build_xpi, validate_extension_dir  # noqa: E402
from bridge.action_engine import HagibisActionEngine  # noqa: E402
from bridge.bidi_marionette_client import (  # noqa: E402
    AsyncWebSocketClient,
    BiDiTelemetryRelay,
    DEFAULT_BIDI_EVENTS,
    FirefoxSessionSupervisor,
    FirefoxSupervisorConfig,
    GeckodriverClient,
    MarionetteClient,
    WebDriverBiDiClient,
    bidi_event_to_browser_incident,
    cubic_bezier_points,
    guard_browser_url,
    measure_pgid_rss_mb,
)
from bridge.daemon import BridgeDaemonConfig, HagibisFirefoxDaemon  # noqa: E402
from bridge.e2e_dashboard_demo import DashboardDemoServer, run_e2e_dashboard_scenario  # noqa: E402
from bridge.hmr_watcher import (  # noqa: E402
    HmrEvent,
    HmrFileWatcher,
    HmrWatcherConfig,
    build_css_hot_swap_js,
    build_form_state_capture_js,
    build_form_state_restore_js,
)
from bridge.install_firefox_bridge import install_native_host  # noqa: E402
from bridge.ipc_bus import (  # noqa: E402
    LocalIpcBus,
    OP_TEXT,
    WS_GUID,
    unix_recv_json,
    unix_send_json,
    ws_encode_frame,
    ws_read_frame,
)
from bridge.native_messaging_host import (  # noqa: E402
    MAX_NATIVE_MSG_BYTES,
    read_native_message,
    write_native_message,
)
from bridge.self_healing_loop import (  # noqa: E402
    BrowserErrorPayload,
    BrowserHealthReport,
    ChronoWarpSnapshotStore,
    DeterministicAstPatcher,
    GovernanceGateAdapter,
    HealingState,
    OtelHealingEmitter,
    SelfHealingOrchestrator,
)
from bridge.session_cloner import (  # noqa: E402
    SessionIntegrityError,
    SessionSecurityError,
    SessionSnapshot,
    SessionStateCloner,
)
from integrations.security_sandbox_guard import SandboxSecurityError  # noqa: E402


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_marionette_packet(writer: asyncio.StreamWriter, obj: Any) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    writer.write(f"{len(raw)}:".encode("ascii") + raw)


async def _read_marionette_packet(reader: asyncio.StreamReader) -> Any:
    digits = bytearray()
    while True:
        ch = await reader.readexactly(1)
        if ch == b":":
            break
        digits.extend(ch)
    length = int(digits.decode("ascii"))
    return json.loads((await reader.readexactly(length)).decode("utf-8"))


class TestHagibisFirefoxBridge(unittest.TestCase):
    def test_01_local_ipc_bus_ws_and_unix_auth_and_pubsub(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="hgb-ipc-test-") as td:
                sock_path = Path(td) / "bridge.sock"
                token = secrets.token_urlsafe(32)
                bus = LocalIpcBus(ws_host="127.0.0.1", ws_port=0, unix_socket_path=sock_path, bearer_token=token)
                await bus.start()
                try:
                    self.assertEqual(stat.S_IMODE(sock_path.stat().st_mode), 0o600)

                    # 1. Unauthorized WebSocket client MUST receive 401
                    bad_ws = AsyncWebSocketClient(
                        f"ws://127.0.0.1:{bus.bound_ws_port}/",
                        headers={"Authorization": "Bearer wrong-token"},
                    )
                    with self.assertRaises(ConnectionError) as ctx:
                        await bad_ws.connect()
                    self.assertIn("401", str(ctx.exception))

                    # 2. Authorized WS subscriber + AF_UNIX publisher pub/sub roundtrip
                    ws = AsyncWebSocketClient(
                        f"ws://127.0.0.1:{bus.bound_ws_port}/?token={token}"
                    )
                    await ws.connect()
                    try:
                        hello = json.loads(await ws.recv_text() or "{}")
                        self.assertEqual(hello["type"], "hello")
                        await ws.send_text(json.dumps({"op": "subscribe", "topics": ["firefox.hmr.*"]}))
                        sub_ack = json.loads(await ws.recv_text() or "{}")
                        self.assertEqual(sub_ack["type"], "subscribed")

                        ur, uw = await asyncio.open_unix_connection(str(sock_path))
                        try:
                            uhello = await unix_recv_json(ur)
                            self.assertEqual(uhello["transport"], "unix")
                            await unix_send_json(
                                uw,
                                {"id": 1, "op": "publish", "topic": "firefox.hmr.css", "payload": {"file": "a.css"}},
                            )
                            ack = await unix_recv_json(ur)
                            self.assertEqual(ack["delivered"], 1)
                        finally:
                            uw.close()
                            await uw.wait_closed()

                        evt = json.loads(await ws.recv_text() or "{}")
                        self.assertEqual(evt["topic"], "firefox.hmr.css")
                        self.assertEqual(evt["payload"]["file"], "a.css")
                    finally:
                        await ws.close()
                finally:
                    await bus.stop()

        asyncio.run(_run())

    def test_02_native_messaging_framing_limit_and_installer(self) -> None:
        buf = io.BytesIO()
        write_native_message(buf, {"type": "dom_mutation", "count": 3})
        buf.seek(0)
        msg = read_native_message(buf)
        self.assertEqual(msg, {"type": "dom_mutation", "count": 3})

        # Reject >16 MiB Native Messaging inbound length prefix without allocating huge buffer
        from bridge.native_messaging_host import MAX_INBOUND_NATIVE_BYTES
        oversized = io.BytesIO(struct.pack("<I", MAX_INBOUND_NATIVE_BYTES + 1) + b"{}")
        with self.assertRaises(ValueError):
            read_native_message(oversized)

        # Oversized outbound payload safely degrades to structured bridge_error
        out = io.BytesIO()
        write_native_message(out, {"blob": "x" * (MAX_NATIVE_MSG_BYTES + 50)})
        out.seek(0)
        err_msg = read_native_message(out)
        self.assertEqual(err_msg["type"], "bridge_error")
        self.assertEqual(err_msg["error"], "outbound_payload_too_large")

        # Installer creates POSIX 0o755 wrapper and valid Firefox host manifest inside temp dir
        with tempfile.TemporaryDirectory(prefix="hgb-nm-inst-") as td:
            wrapper = Path(td) / "bin" / "hagibis-firefox-native-host"
            mdir = Path(td) / "native-messaging-hosts"
            info = install_native_host(wrapper_path=wrapper, manifest_dir=mdir)
            self.assertTrue(wrapper.is_file())
            self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode), 0o755)
            manifest = json.loads(Path(info["manifest_path"]).read_text(encoding="utf-8"))
            self.assertEqual(manifest["name"], NATIVE_HOST_NAME)
            self.assertEqual(manifest["path"], str(wrapper))
            self.assertEqual(manifest["allowed_extensions"], [EXTENSION_ID])

    def test_03_marionette_v3_and_bidi_clients_bezier_shadow_ssrf(self) -> None:
        # SSRF & URI guard
        with self.assertRaises(SandboxSecurityError):
            guard_browser_url("http://169.254.169.254/latest/meta-data/", allow_local_dev=True)
        with self.assertRaises(SandboxSecurityError):
            guard_browser_url("file:///etc/passwd", allow_local_dev=True)
        self.assertEqual(guard_browser_url("http://127.0.0.1:8998/", allow_local_dev=True), "http://127.0.0.1:8998/")

        # Bezier trajectory bounds
        pts = cubic_bezier_points(10, 20, 200, 150, steps=12)
        self.assertEqual(len(pts), 12)
        self.assertEqual(pts[-1], (200, 150))

        # BiDi event normalization matching browser_snoop.rs schema
        inc_js = bidi_event_to_browser_incident({
            "method": "log.entryAdded",
            "params": {
                "level": "error",
                "type": "javascript",
                "text": "TypeError: x is null",
                "stackTrace": {"callFrames": [{"functionName": "render", "url": "http://127.0.0.1/app.js", "lineNumber": 12, "columnNumber": 4}]},
            },
        })
        assert inc_js is not None
        self.assertEqual(inc_js["severity"], "Fatal")
        self.assertIn("UnhandledDomException", inc_js["kind"])

        inc_net = bidi_event_to_browser_incident({
            "method": "network.responseCompleted",
            "params": {"request": {"url": "http://127.0.0.1/api", "method": "POST"}, "response": {"status": 503, "statusText": "Unavailable"}},
        })
        assert inc_net is not None
        self.assertEqual(inc_net["severity"], "Error")
        self.assertIn("NetworkFailure", inc_net["kind"])

        async def _run_protocols() -> None:
            seen_m3: List[str] = []

            async def _m3_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                _write_marionette_packet(w, {"applicationType": "gecko", "marionetteProtocol": 3})
                await w.drain()
                try:
                    while True:
                        pkt = await _read_marionette_packet(r)
                        _, mid, cmd, params = pkt
                        seen_m3.append(cmd)
                        if cmd == "WebDriver:NewSession":
                            _write_marionette_packet(w, [1, mid, None, {"sessionId": "m3-test"}])
                        elif cmd == "WebDriver:ExecuteScript":
                            _write_marionette_packet(w, [1, mid, None, {"value": "ok-title"}])
                        else:
                            _write_marionette_packet(w, [1, mid, None, {"value": None}])
                        await w.drain()
                except (asyncio.IncompleteReadError, ConnectionError):
                    pass
                finally:
                    w.close()

            m3_srv = await asyncio.start_server(_m3_handler, "127.0.0.1", 0)
            m3_port = int(m3_srv.sockets[0].getsockname()[1])

            bidi_events_seen: List[Dict[str, Any]] = []
            bidi_methods_seen: List[str] = []

            async def _bidi_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                raw_hdr = await r.readuntil(b"\r\n\r\n")
                hdrs: Dict[str, str] = {}
                for ln in raw_hdr.decode("iso-8859-1").split("\r\n")[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                accept = base64.b64encode(hashlib.sha1((hdrs["sec-websocket-key"] + WS_GUID).encode("ascii")).digest()).decode("ascii")
                w.write((
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii"))
                await w.drain()
                try:
                    while True:
                        _, opcode, data = await ws_read_frame(r, expect_masked=True)
                        if opcode == 0x8:
                            break
                        req = json.loads(data.decode("utf-8"))
                        cid, method = req["id"], req["method"]
                        bidi_methods_seen.append(method)
                        result: Dict[str, Any] = {}
                        if method == "session.new":
                            result = {"sessionId": "bidi-test"}
                        elif method == "browsingContext.getTree":
                            result = {"contexts": [{"context": "ctx-1"}]}
                        elif method == "script.callFunction":
                            result = {"result": {"type": "string", "value": json.dumps([{"framePath": "top::shadow", "tag": "button", "id": "ok", "text": "Go", "rect": {"x": 0, "y": 0, "w": 10, "h": 10}}])}}
                        elif method == "storage.getCookies":
                            result = {"cookies": [{"name": "sid", "value": "abc", "domain": "127.0.0.1"}]}
                        w.write(ws_encode_frame(json.dumps({"id": cid, "type": "success", "result": result}).encode("utf-8"), OP_TEXT))
                        if method == "session.subscribe":
                            w.write(ws_encode_frame(json.dumps({"type": "event", "method": "log.entryAdded", "params": {"level": "error", "type": "javascript", "text": "boom"}}).encode("utf-8"), OP_TEXT))
                        await w.drain()
                except (asyncio.IncompleteReadError, ConnectionError):
                    pass
                finally:
                    w.close()

            bidi_srv = await asyncio.start_server(_bidi_handler, "127.0.0.1", 0)
            bidi_port = int(bidi_srv.sockets[0].getsockname()[1])
            try:
                m3 = MarionetteClient("127.0.0.1", m3_port)
                hello = await m3.connect()
                self.assertEqual(hello["marionetteProtocol"], 3)
                sess = await m3.new_session()
                self.assertEqual(sess["sessionId"], "m3-test")
                await m3.navigate("http://127.0.0.1:8998/", allow_local_dev=True)
                self.assertEqual(await m3.execute_script("return document.title;"), "ok-title")
                await m3.delete_session()
                await m3.close()
                self.assertEqual(seen_m3, ["WebDriver:NewSession", "WebDriver:Navigate", "WebDriver:ExecuteScript", "WebDriver:DeleteSession"])

                bidi = WebDriverBiDiClient(f"ws://127.0.0.1:{bidi_port}/session")
                received_ev = asyncio.Event()

                async def _on_log(ev: Dict[str, Any]) -> None:
                    bidi_events_seen.append(ev)
                    received_ev.set()

                bidi.on_event("log.entryAdded", _on_log)
                await bidi.connect()
                await bidi.session_new()
                await bidi.subscribe()
                await asyncio.wait_for(received_ev.wait(), timeout=2.0)
                ctx = (await bidi.get_tree())[0]["context"]
                await bidi.navigate(ctx, "http://127.0.0.1:8998/", allow_local_dev=True)
                hits = await bidi.query_shadow_and_iframes(ctx, "button#ok")
                self.assertEqual(hits["matches"][0]["framePath"], "top::shadow")
                await bidi.move_mouse_bezier(ctx, 100, 120, steps=6)
                await bidi.drag_and_drop(ctx, (10, 10), (80, 90))
                await bidi.type_text(ctx, "hi", min_delay_ms=1, max_delay_ms=2)
                cookies = await bidi.get_cookies()
                self.assertEqual(cookies[0]["name"], "sid")
                await bidi.set_cookie(name="a", value="1", domain="127.0.0.1")
                await bidi.session_end()
                await bidi.close()
                self.assertEqual(len(bidi_events_seen), 1)
                self.assertIn("input.performActions", bidi_methods_seen)
            finally:
                m3_srv.close()
                bidi_srv.close()
                await m3_srv.wait_closed()
                await bidi_srv.wait_closed()

        asyncio.run(_run_protocols())

    def test_04_hmr_watcher_pushes_debounced_events_over_live_ws_with_form_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-hmr-ws-") as td:
            ws_root = Path(td) / "workspace"
            ws_root.mkdir()
            css = ws_root / "app.css"
            html = ws_root / "index.html"
            css.write_text("body { color: black; }\n", encoding="utf-8")
            html.write_text("<html><body><input id='q'></body></html>\n", encoding="utf-8")

            sock_path = Path(td) / "ipc.sock"
            token = secrets.token_urlsafe(32)
            bus = LocalIpcBus(ws_host="127.0.0.1", ws_port=0, unix_socket_path=sock_path, bearer_token=token)
            bus.start_in_background()
            watcher = HmrFileWatcher(
                HmrWatcherConfig(root_dir=ws_root, poll_interval_ms=30, debounce_ms=20),
                ipc_bus=bus,
            )
            try:
                watcher.prime()
                # Connect WS subscriber, then modify CSS & HTML
                async def _verify() -> List[Dict[str, Any]]:
                    cli = AsyncWebSocketClient(f"ws://127.0.0.1:{bus.bound_ws_port}/?token={token}")
                    await cli.connect()
                    try:
                        await cli.recv_text()  # hello
                        css.write_text("body { color: #22d3ee; }\n", encoding="utf-8")
                        html.write_text("<html><body><input id='q' value='ok'></body></html>\n", encoding="utf-8")
                        watcher.poll_once(flush_immediately=True)
                        got = []
                        for _ in range(2):
                            raw = await asyncio.wait_for(cli.recv_text(), timeout=2.0)
                            if raw:
                                got.append(json.loads(raw))
                        return got
                    finally:
                        await cli.close()

                msgs = asyncio.run(_verify())
                by_type = {m["payload"]["event_type"]: m["payload"] for m in msgs}
                self.assertIn("css_hot_swap", by_type)
                self.assertIn("#22d3ee", by_type["css_hot_swap"]["inline_content"])
                self.assertIn("html_refresh", by_type)
                self.assertTrue(by_type["html_refresh"]["preserve_form_state"])
                self.assertIn("__HGB_HMR_STATE__", by_type["html_refresh"]["capture_state_js"])
                self.assertIn("window.scrollTo", build_form_state_restore_js())
                self.assertIn("hgb-hmr-css-", build_css_hot_swap_js("app.css", "a{}"))
                self.assertIn("password", build_form_state_capture_js())
            finally:
                watcher.stop()
                bus.stop_background()

    def test_05_self_healing_closed_loop_patch_rollback_pathjail_and_killswitch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-heal-") as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            snap_dir = Path(td) / "snaps"
            otel_log = Path(td) / "otel.jsonl"
            outside = Path(td) / "secret.txt"
            outside.write_text("SECRET", encoding="utf-8")

            js_file = ws / "app.js"
            js_file.write_text("const label = user.name;\n", encoding="utf-8")
            py_file = ws / "srv.py"
            py_file.write_text("def greet(name)\n    return name\n", encoding="utf-8")
            escape_link = ws / "evil.js"
            os.symlink(outside, escape_link)

            gate = GovernanceGateAdapter()
            snaps = ChronoWarpSnapshotStore(snap_dir)
            otel = OtelHealingEmitter(otel_log)

            # 1. JS null-guard auto-patch -> healed + OTel receipt
            calls = {"n": 0}
            def _js_check(_rel: Any) -> BrowserHealthReport:
                calls["n"] += 1
                if calls["n"] == 1:
                    return BrowserHealthReport(
                        healthy=False,
                        errors=[BrowserErrorPayload(
                            message="TypeError: Cannot read properties of null (reading 'name')",
                            source_url="http://127.0.0.1:8998/app.js",
                            line=1,
                        )],
                    )
                return BrowserHealthReport(healthy=True)

            orch = SelfHealingOrchestrator(ws, render_and_check=_js_check, governance_gate=gate, snapshot_store=snaps, otel_emitter=otel)
            out_js = orch.run_closed_loop("app.js")
            self.assertEqual(out_js.status, "healed")
            self.assertEqual(out_js.strategy, "js_optional_chaining_guard")
            self.assertIn("user?.name", js_file.read_text(encoding="utf-8"))

            # 2. Python missing-colon AST patch -> healed
            out_py = orch.handle_browser_error(BrowserErrorPayload(
                message="SyntaxError: expected ':'",
                source_url="srv.py:1",
                line=1,
            ))
            self.assertEqual(out_py.status, "healed")
            self.assertEqual(out_py.strategy, "python_ast_missing_colon")
            self.assertIn("def greet(name):", py_file.read_text(encoding="utf-8"))

            # 3. Failed post-patch health check -> automatic Chrono-Warp rollback
            rb_file = ws / "bad.js"
            original_bad = "const title = item.title;\n"
            rb_file.write_text(original_bad, encoding="utf-8")
            rb_orch = SelfHealingOrchestrator(
                ws,
                render_and_check=lambda _r: BrowserHealthReport(healthy=False, errors=[BrowserErrorPayload(message="Still broken", source_url="bad.js", line=1)]),
                governance_gate=gate,
                snapshot_store=snaps,
                otel_emitter=otel,
            )
            out_rb = rb_orch.handle_browser_error(BrowserErrorPayload(
                message="TypeError: Cannot read properties of undefined (reading 'title')",
                source_url="bad.js",
                line=1,
            ))
            self.assertEqual(out_rb.status, "rolled_back")
            self.assertTrue(out_rb.rolled_back)
            self.assertEqual(rb_file.read_text(encoding="utf-8"), original_bad)

            # 4. Path traversal & symlink escape -> blocked_security
            t1 = orch.handle_browser_error(BrowserErrorPayload(message="err", source_url="http://127.0.0.1/../../etc/passwd"))
            self.assertEqual(t1.status, "blocked_security")
            t2 = orch.handle_browser_error(BrowserErrorPayload(message="err", source_url="evil.js"))
            self.assertEqual(t2.status, "blocked_security")

            # 5. Kill-switch engaged -> blocked_governance
            gate.set_kill_switch(True, "test_halt")
            t3 = orch.handle_browser_error(BrowserErrorPayload(message="err", source_url="app.js"))
            self.assertEqual(t3.status, "blocked_governance")
            self.assertTrue(gate.verify_audit_chain())

            # OTel JSONL sink received valid entries
            lines = [json.loads(ln) for ln in otel_log.read_text(encoding="utf-8").splitlines()]
            self.assertGreaterEqual(len(lines), 5)

    def test_06_session_cloner_0600_hmac_allowlist_vfat_block_and_sqlite(self) -> None:
        with self.assertRaises(SessionSecurityError):
            SessionStateCloner(store_dir=Path("/media/toshiba/Lexar/hagibis/sessions"))

        with tempfile.TemporaryDirectory(prefix="hgb-sess-") as td:
            store = Path(td) / "sessions"
            cloner = SessionStateCloner(store_dir=store)
            snap = SessionSnapshot(
                snapshot_name="dev-auth",
                source_profile="default",
                allowed_domains=["127.0.0.1"],
                cookies=[
                    {"name": "session", "value": "local-tok", "domain": "127.0.0.1"},
                    {"name": "bank", "value": "secret-tok", "domain": "bank.example.com"},
                ],
                local_storage={
                    "http://127.0.0.1:8998": {"theme": "dark"},
                    "https://bank.example.com": {"pin": "9999"},
                },
            )
            saved = cloner.save_snapshot(snap)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
            loaded = cloner.load_snapshot(saved)
            self.assertEqual(len(loaded.cookies), 1)
            self.assertEqual(loaded.cookies[0]["name"], "session")
            self.assertEqual(list(loaded.local_storage.keys()), ["http://127.0.0.1:8998"])

            # Tamper HMAC -> SessionIntegrityError
            env = json.loads(saved.read_text(encoding="utf-8"))
            env["hmac_sha256"] = "0" * 64
            saved.write_text(json.dumps(env), encoding="utf-8")
            with self.assertRaises(SessionIntegrityError):
                cloner.load_snapshot(saved)

            # Safe temp-copy export from Firefox cookies.sqlite
            prof = Path(td) / "ff_prof"
            prof.mkdir()
            db = sqlite3.connect(str(prof / "cookies.sqlite"))
            db.execute("CREATE TABLE moz_cookies (name TEXT, value TEXT, host TEXT, path TEXT, isSecure INT, isHttpOnly INT, sameSite INT, expiry INT)")
            db.execute("INSERT INTO moz_cookies VALUES ('hgb', '1', '127.0.0.1', '/', 0, 1, 1, 1893456000)")
            db.execute("INSERT INTO moz_cookies VALUES ('skip', '2', 'tracker.bad', '/', 1, 1, 0, 1893456000)")
            db.commit()
            db.close()
            exported = cloner.export_cookies_from_firefox_profile(prof, ["127.0.0.1"])
            self.assertEqual(len(exported), 1)
            self.assertEqual(exported[0]["name"], "hgb")

    def test_07_firefox_supervisor_user_js_pgid_reaping_and_manifest_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-sup-") as td:
            sup = FirefoxSessionSupervisor(FirefoxSupervisorConfig(profile_dir=Path(td) / "prof", marionette_port=3838))
            user_js = sup.write_user_js()
            txt = user_js.read_text(encoding="utf-8")
            self.assertIn('"dom.ipc.processCount", 2', txt)
            self.assertIn('"marionette.port", 3838', txt)
            self.assertIn('"browser.cache.disk.enable", false', txt)

            # Controlled child process group reaping test (zero zombies)
            async def _reap_test() -> None:
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(60)"],
                    start_new_session=True,
                )
                sup._proc = proc
                sup._pgid = os.getpgid(proc.pid)
                self.assertGreater(measure_pgid_rss_mb(sup._pgid), 0.0)
                await sup.stop(grace_s=1.0)
                self.assertIsNotNone(proc.poll())

            asyncio.run(_reap_test())

        # Validate MV3 manifest & Enterprise policies JSON + JS syntax
        manifest = json.loads((_REPO_ROOT / "bridge/extension/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["browser_specific_settings"]["gecko"]["id"], EXTENSION_ID)
        policies = json.loads((_REPO_ROOT / "bridge/policies/policies.json").read_text(encoding="utf-8"))
        self.assertTrue(policies["policies"]["DisableTelemetry"])
        self.assertFalse(policies["policies"]["Preferences"]["devtools.chrome.enabled"]["Value"])

        if shutil.which("node"):
            for js in ("bridge/extension/background.js", "bridge/extension/content_bridge.js"):
                res = subprocess.run(["node", "--check", str(_REPO_ROOT / js)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"node --check failed on {js}: {res.stderr}")

    def test_08_daemon_status_once_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-daemon-") as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            (ws / "index.html").write_text("<html></html>", encoding="utf-8")
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=ws,
                    ws_port=0,
                    unix_socket_path=Path(td) / "d.sock",
                    session_store_dir=Path(td) / "sess",
                )
            )
            daemon.start()
            try:
                st = daemon.status()
                self.assertTrue(st["started"])
                self.assertTrue(st["audit_chain_valid"])
                self.assertFalse(st["kill_switch_engaged"])
            finally:
                daemon.stop()

    def test_09_live_headless_firefox_marionette_smoke(self) -> None:
        if not shutil.which("firefox"):
            self.skipTest("Mozilla Firefox not installed on PATH")

        # Serve a real local loopback HTML page
        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"<!doctype html><html><head><title>HGB_FIREFOX_OK</title></head><body><h1>Symbiosis</h1></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        http_port = int(httpd.server_address[1])
        http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        http_thread.start()

        async def _live_ff() -> Tuple[int, str, str]:
            # Snap-confined Firefox isolates /tmp, so create the ephemeral test profile under ~/.hgb/firefox_profile.
            ff_base = Path.home() / ".hgb" / "firefox_profile"
            ff_base.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="hgb-live-ff-", dir=str(ff_base)) as td:
                m_port = _free_tcp_port()
                sup = FirefoxSessionSupervisor(
                    FirefoxSupervisorConfig(
                        profile_dir=Path(td) / "profile",
                        headless=True,
                        marionette_port=m_port,
                        remote_debugging_port=0,
                    )
                )
                try:
                    await sup.start()
                    client = MarionetteClient("127.0.0.1", m_port, timeout=15.0)
                    try:
                        hello = await client.connect()
                        proto = int(hello["marionetteProtocol"])
                        await client.new_session()
                        await client.navigate(f"http://127.0.0.1:{http_port}/", allow_local_dev=True)
                        title = str(await client.execute_script("return document.title;"))
                        cur_url = await client.get_current_url()
                        await client.delete_session()
                        return proto, title, cur_url
                    finally:
                        await client.close()
                finally:
                    await sup.shutdown()

        try:
            proto, title, cur_url = asyncio.run(_live_ff())
            self.assertEqual(proto, 3)
            self.assertEqual(title, "HGB_FIREFOX_OK")
            self.assertIn(f"127.0.0.1:{http_port}", cur_url)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_10_bidi_telemetry_relay_canvas_deep_iframe_and_profile_flags(self) -> None:
        # 1. Verify standalone reference user.js prefs (unthrottled + 8 GB safe + chrome debugger locked off)
        user_js = (_REPO_ROOT / "bridge" / "firefox_profile" / "user.js").read_text(encoding="utf-8")
        for expected in (
            '"marionette.port", 2828',
            '"remote.active-protocols", 3',
            '"devtools.debugger.remote-enabled", true',
            '"devtools.debugger.force-local", true',
            '"devtools.debugger.prompt-connection", false',
            '"devtools.chrome.enabled", false',
            '"dom.min_background_timeout_value", 250',
            '"dom.timeout.enable_budget_timer_throttling", true',
            '"network.websocket.max-connections", 200',
            '"dom.ipc.processCount", 2',
            '"dom.ipc.processCount.webIsolated", 1',
            '"browser.cache.disk.enable", false',
        ):
            self.assertIn(expected, user_js)
        self.assertIn("network.fetchError", DEFAULT_BIDI_EVENTS)

        # 2. Verify launch flags enforce loopback-only --start-debugger-server
        with tempfile.TemporaryDirectory(prefix="hgb-ff-flags-") as td:
            sup = FirefoxSessionSupervisor(
                FirefoxSupervisorConfig(
                    profile_dir=Path(td) / "prof",
                    headless=True,
                    marionette_port=2829,
                    remote_debugging_port=9223,
                    debugger_server_port=6001,
                    firefox_binary="/usr/bin/firefox",
                )
            )
            cmd = sup.build_firefox_launch_command()
            self.assertIn("--start-debugger-server", cmd)
            idx = cmd.index("--start-debugger-server")
            self.assertEqual(cmd[idx + 1], "127.0.0.1:6001")
            self.assertIn("--remote-debugging-port", cmd)
            self.assertIn("--marionette", cmd)
            generated_prefs = sup.write_user_js().read_text(encoding="utf-8")
            self.assertIn('user_pref("devtools.debugger.force-local", true);', generated_prefs)
            self.assertIn('user_pref("devtools.chrome.enabled", false);', generated_prefs)
            self.assertIn('user_pref("dom.timeout.enable_budget_timer_throttling", true);', generated_prefs)

        # 3. Live loopback mock BiDi WS server testing relay + deep contexts + canvas + preload
        async def _scenario() -> Tuple[Dict[str, int], List[Tuple[str, Dict[str, Any]]], Dict[str, Any], Dict[str, Any], str, Dict[str, Any]]:
            received_methods: List[str] = []
            perform_actions_seen: List[Dict[str, Any]] = []
            bus_events: List[Tuple[str, Dict[str, Any]]] = []

            class _FakeBus:
                def publish_threadsafe(self, topic: str, payload: Dict[str, Any], source: str = "") -> None:
                    bus_events.append((topic, payload))

            async def _handle_bidi_ws(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    raw_hdr = await reader.readuntil(b"\r\n\r\n")
                    key = ""
                    for ln in raw_hdr.decode("iso-8859-1").split("\r\n"):
                        if ln.lower().startswith("sec-websocket-key:"):
                            key = ln.split(":", 1)[1].strip()
                    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                    writer.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    await writer.drain()

                    while True:
                        _fin, _op, data = await ws_read_frame(reader, expect_masked=True)
                        if _op != OP_TEXT:
                            break
                        req = json.loads(data.decode("utf-8"))
                        cid = req["id"]
                        method = req["method"]
                        params = req.get("params") or {}
                        received_methods.append(method)

                        result: Dict[str, Any] = {}
                        if method == "session.new":
                            result = {"sessionId": "bidi-test-1"}
                        elif method == "browsingContext.getTree":
                            result = {
                                "contexts": [
                                    {
                                        "context": "ctx-top",
                                        "children": [{"context": "ctx-iframe-xorigin", "children": []}],
                                    }
                                ]
                            }
                        elif method == "script.callFunction":
                            fn = params.get("functionDeclaration", "")
                            ctx = (params.get("target") or {}).get("context")
                            if "left: r.left" in fn:
                                result = {"result": {"type": "string", "value": json.dumps({"left": 100, "top": 50, "width": 200, "height": 100})}}
                            elif "getImageData" in fn:
                                result = {"result": {"type": "string", "value": json.dumps([12, 34, 56, 255])}}
                            elif "toDataURL" in fn:
                                result = {"result": {"type": "string", "value": "data:image/png;base64,iVBORw0KGgo="}}
                            else:
                                hit = [{"framePath": "top::shadow" if ctx == "ctx-iframe-xorigin" else "top", "tag": "button", "id": f"btn-{ctx}", "text": "OK", "rect": {"x": 1, "y": 2, "w": 10, "h": 10}}]
                                result = {"result": {"type": "string", "value": json.dumps(hit)}}
                        elif method == "input.performActions":
                            perform_actions_seen.append(params)
                            result = {}
                        elif method == "script.addPreloadScript":
                            result = {"script": "preload-1"}
                        elif method == "session.subscribe":
                            result = {}

                        writer.write(ws_encode_frame(json.dumps({"id": cid, "type": "success", "result": result}).encode("utf-8"), opcode=OP_TEXT, mask=False))
                        await writer.drain()

                        if method == "session.subscribe":
                            events = [
                                {"type": "event", "method": "log.entryAdded", "params": {"type": "console", "level": "info", "text": "boot ok"}},
                                {
                                    "type": "event",
                                    "method": "log.entryAdded",
                                    "params": {
                                        "type": "javascript",
                                        "level": "error",
                                        "text": "TypeError: x is null",
                                        "stackTrace": {"callFrames": [{"functionName": "render", "url": "http://127.0.0.1:8000/app.js", "lineNumber": 4, "columnNumber": 2}]},
                                    },
                                },
                                {"type": "event", "method": "network.beforeRequestSent", "params": {"request": {"url": "http://127.0.0.1:8000/api", "method": "GET"}}},
                                {"type": "event", "method": "network.responseCompleted", "params": {"request": {"url": "http://127.0.0.1:8000/api"}, "response": {"status": 200}}},
                                {"type": "event", "method": "network.fetchError", "params": {"errorText": "NS_ERROR_CONNECTION_REFUSED"}},
                                {
                                    "type": "event",
                                    "method": "script.message",
                                    "params": {
                                        "channel": "hgb_telemetry",
                                        "data": {"type": "object", "value": [["kind", {"type": "string", "value": "ws_frame"}], ["direction", {"type": "string", "value": "in"}]]},
                                    },
                                },
                                {
                                    "type": "event",
                                    "method": "script.message",
                                    "params": {
                                        "channel": "hgb_telemetry",
                                        "data": {"kind": "layout_thrash", "cls": 0.14},
                                    },
                                },
                            ]
                            for ev in events:
                                writer.write(ws_encode_frame(json.dumps(ev).encode("utf-8"), opcode=OP_TEXT, mask=False))
                            await writer.drain()
                except Exception:
                    pass
                finally:
                    writer.close()

            srv = await asyncio.start_server(_handle_bidi_ws, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            fake_bus = _FakeBus()
            client = WebDriverBiDiClient(f"ws://127.0.0.1:{port}/session", timeout=5.0)
            relay = BiDiTelemetryRelay(client, fake_bus)
            try:
                await client.connect()
                await client.session_new()
                await client.subscribe()
                await asyncio.sleep(0.15)
                deep = await client.query_deep_browsing_contexts("button")
                await client.draw_canvas_path("ctx-top", "#paint", [(0.1, 0.2), (0.9, 0.8)], steps_per_segment=4)
                px = await client.read_canvas_pixel("ctx-top", "#paint", 5, 5)
                snap_url = await client.snapshot_canvas_data_url("ctx-top", "#paint")
                preload = await client.install_page_telemetry_preload("ctx-top")
                self.assertTrue(perform_actions_seen)
                return dict(relay.relayed_counts), bus_events, deep, px, snap_url, preload
            finally:
                await client.close()
                srv.close()
                await srv.wait_closed()

        counts, bus_events, deep, px, snap_url, preload = asyncio.run(_scenario())
        topics = [t for t, _ in bus_events]
        for required_topic in (
            "firefox.bidi.console",
            "firefox.bidi.runtime_exception",
            "browser.error",
            "firefox.bidi.network_request",
            "firefox.bidi.network_response",
            "firefox.bidi.network_error",
            "firefox.bidi.ws_frame",
            "firefox.bidi.layout_thrash",
        ):
            self.assertIn(required_topic, topics)
        self.assertGreaterEqual(sum(counts.values()), 7)
        self.assertEqual(deep["contexts_scanned"], 2)
        self.assertEqual({m["contextId"] for m in deep["matches"]}, {"ctx-top", "ctx-iframe-xorigin"})
        self.assertEqual(px["rgba"], [12, 34, 56, 255])
        self.assertTrue(snap_url.startswith("data:image/png;base64,"))
        self.assertEqual(preload.get("script"), "preload-1")

    def test_11_self_healing_fsm_transitions_and_hmr_state_resume(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-fsm-test-") as td:
            root = Path(td) / "ws"
            root.mkdir()
            bad_js = root / "app.js"
            bad_js.write_text("const v = user.name;\n", encoding="utf-8")

            # 1. HEALTH_VERIFIED path
            orch_ok = SelfHealingOrchestrator(
                root,
                render_and_check=lambda _rel: BrowserHealthReport(healthy=True),
                snapshot_store=ChronoWarpSnapshotStore(Path(td) / "snaps1"),
                governance_gate=GovernanceGateAdapter(),
            )
            out_ok = orch_ok.handle_browser_error(
                BrowserErrorPayload(
                    message="TypeError: user is null",
                    source_url="http://127.0.0.1:8000/app.js",
                    line=1,
                    col=1,
                )
            )
            self.assertEqual(out_ok.status, "healed")
            self.assertEqual(out_ok.final_state, HealingState.HEALTH_VERIFIED.value)
            states_ok = [t["to_state"] for t in out_ok.state_trace]
            self.assertEqual(
                states_ok,
                [
                    HealingState.ERROR_CAPTURED.value,
                    HealingState.CONTEXT_ASSEMBLED.value,
                    HealingState.GOVERNANCE_CHECK.value,
                    HealingState.SNAPSHOT_CAPTURED.value,
                    HealingState.AST_PATCHED.value,
                    HealingState.HOT_RELOAD_DISPATCHED.value,
                    HealingState.HEALTH_VERIFIED.value,
                ],
            )

            # 2. ROLLED_BACK path
            bad_js.write_text("const v = user.name;\n", encoding="utf-8")
            orch_rb = SelfHealingOrchestrator(
                root,
                render_and_check=lambda _rel: BrowserHealthReport(
                    healthy=False,
                    errors=[BrowserErrorPayload(message="post-patch boom", source_url="http://127.0.0.1:8000/app.js")],
                ),
                snapshot_store=ChronoWarpSnapshotStore(Path(td) / "snaps2"),
                governance_gate=GovernanceGateAdapter(),
            )
            out_rb = orch_rb.handle_browser_error(
                BrowserErrorPayload(
                    message="TypeError: user is null",
                    source_url="http://127.0.0.1:8000/app.js",
                    line=1,
                )
            )
            self.assertEqual(out_rb.status, "rolled_back")
            self.assertEqual(out_rb.final_state, HealingState.ROLLED_BACK.value)
            self.assertEqual(bad_js.read_text(encoding="utf-8"), "const v = user.name;\n")

            # 3. HALTED path (kill switch)
            gate_halt = GovernanceGateAdapter()
            gate_halt.set_kill_switch(True, "test_halt")
            orch_halt = SelfHealingOrchestrator(
                root,
                render_and_check=lambda _rel: BrowserHealthReport(healthy=True),
                snapshot_store=ChronoWarpSnapshotStore(Path(td) / "snaps3"),
                governance_gate=gate_halt,
            )
            out_halt = orch_halt.handle_browser_error(
                BrowserErrorPayload(
                    message="TypeError: user is null",
                    source_url="http://127.0.0.1:8000/app.js",
                    line=1,
                )
            )
            self.assertEqual(out_halt.status, "blocked_governance")
            self.assertEqual(out_halt.final_state, HealingState.HALTED.value)

            # 4. Daemon wires healing.outcome + state-preserving firefox.hmr.apply
            bad_js.write_text("const v = user.name;\n", encoding="utf-8")
            ipc = LocalIpcBus(ws_port=0, unix_socket_path=Path(td) / "d.sock")
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=root,
                    ws_port=0,
                    debugger_server_port=6002,
                    session_store_dir=Path(td) / "sessions",
                ),
                ipc_bus=ipc,
                render_and_check=lambda _rel: BrowserHealthReport(healthy=True),
            )
            captured: List[Tuple[str, Dict[str, Any]]] = []
            daemon.ipc_bus.subscribe("healing.outcome", lambda env: captured.append(("healing.outcome", env.get("payload", env))))
            daemon.ipc_bus.subscribe("firefox.hmr.apply", lambda env: captured.append(("firefox.hmr.apply", env.get("payload", env))))
            daemon.start()
            try:
                daemon._on_browser_error_event(
                    {
                        "message": "TypeError: user is null",
                        "source_url": "http://127.0.0.1:8000/app.js",
                        "line": 1,
                        "col": 1,
                    }
                )
                deadline = time.monotonic() + 3.0
                st = daemon.status()
                while time.monotonic() < deadline and (
                    st["last_healing_state"] != HealingState.HEALTH_VERIFIED.value
                    or len(captured) < 2
                ):
                    time.sleep(0.05)
                    st = daemon.status()
                self.assertEqual(st["debugger_server_port"], 6002)
                self.assertEqual(st["last_healing_state"], HealingState.HEALTH_VERIFIED.value)
                self.assertFalse(st["bidi_relay_active"])
            finally:
                daemon.stop()

            by_topic = {t: p for t, p in captured}
            self.assertIn("healing.outcome", by_topic)
            self.assertEqual(by_topic["healing.outcome"]["final_state"], HealingState.HEALTH_VERIFIED.value)
            self.assertTrue(len(by_topic["healing.outcome"]["state_trace"]) >= 6)
            self.assertIn("firefox.hmr.apply", by_topic)
            self.assertTrue(by_topic["firefox.hmr.apply"]["preserve_state"])
            self.assertEqual(by_topic["firefox.hmr.apply"]["event_type"], "js_reload")

    def test_12_extension_indexeddb_ws_inspector_layout_thrash_and_js_vm(self) -> None:
        bg_path = _REPO_ROOT / "bridge" / "extension" / "background.js"
        cb_path = _REPO_ROOT / "bridge" / "extension" / "content_bridge.js"
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary not available on PATH")

        # 1. Syntax check both MV3 scripts
        chk = subprocess.run([node_bin, "--check", str(bg_path), str(cb_path)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        # 2. Node VM runtime test verifying ws_frame, layout_thrash, state preservation, password exclusion, and async IndexedDB
        vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const code = fs.readFileSync(process.argv[1], 'utf8');
const emitted = [];
let messageHandler = null;
let rafCb = null;
let perfCb = null;
let nowMs = 1000;

const lsMap = new Map([['theme', 'dark']]);
const ssMap = new Map([['tab', '1']]);

// In-memory IndexedDB fake
const idbData = { appdb: { items: [{ id: 1, label: 'alpha' }] } };
function makeRequest(fn) {
  const req = { result: undefined, onsuccess: null, onerror: null, onupgradeneeded: null };
  setTimeout(() => fn(req), 0);
  return req;
}
const fakeIndexedDB = {
  databases: async () => Object.keys(idbData).map((name) => ({ name, version: 1 })),
  open: (name) => makeRequest((req) => {
    if (!idbData[name]) idbData[name] = {};
    const storeMap = idbData[name];
    const db = {
      version: 1,
      objectStoreNames: {
        _list: () => Object.keys(storeMap),
        contains: (sn) => Object.prototype.hasOwnProperty.call(storeMap, sn),
        get length() { return Object.keys(storeMap).length; },
        [Symbol.iterator]: function* () { yield* Object.keys(storeMap); },
      },
      createObjectStore: (sn) => { if (!storeMap[sn]) storeMap[sn] = []; },
      transaction: (names) => {
        const tx = {
          oncomplete: null,
          onerror: null,
          objectStore: (sn) => ({
            getAll: () => makeRequest((g) => { g.result = (storeMap[sn] || []).slice(); if (g.onsuccess) g.onsuccess(); }),
            put: (rec) => { if (!storeMap[sn]) storeMap[sn] = []; storeMap[sn].push(rec); },
          }),
        };
        setTimeout(() => { if (tx.oncomplete) tx.oncomplete(); }, 5);
        return tx;
      },
      close: () => {},
    };
    req.result = db;
    if (req.onupgradeneeded) req.onupgradeneeded({ target: req });
    if (req.onsuccess) req.onsuccess({ target: req });
  }),
};

const userInput = {
  nodeType: 1, tagName: 'INPUT', id: 'username', name: 'username', value: 'alice',
  selectionStart: 2, selectionEnd: 5, classList: { length: 0 }, parentElement: null,
  getAttribute: (a) => (a === 'type' ? 'text' : null),
  focus: function () { doc.activeElement = this; },
  setSelectionRange: function (s, e) { this.selectionStart = s; this.selectionEnd = e; },
};
const pwInput = {
  nodeType: 1, tagName: 'INPUT', id: 'pw', name: 'password', value: 'SECRET_123',
  selectionStart: 0, selectionEnd: 3, classList: { length: 0 }, parentElement: null,
  getAttribute: (a) => (a === 'type' ? 'password' : null),
  focus: () => {},
};
const byId = { username: userInput, pw: pwInput };
const doc = {
  documentElement: { outerHTML: '<html><body>ok</body></html>' },
  head: { appendChild: () => {} },
  activeElement: userInput,
  querySelectorAll: (sel) => (sel === 'input, textarea, select' ? [userInput, pwInput] : []),
  getElementById: (id) => byId[id] || null,
  querySelector: () => null,
  createElement: () => ({ id: '', textContent: '' }),
};

class BaseWS {
  constructor(url) { this.url = url; this.readyState = 1; this._l = {}; }
  addEventListener(ev, cb) { (this._l[ev] = this._l[ev] || []).push(cb); }
  send(data) { this._sent = data; }
  _emitMsg(data) { (this._l.message || []).forEach((cb) => cb({ data })); }
}
BaseWS.CONNECTING = 0; BaseWS.OPEN = 1; BaseWS.CLOSING = 2; BaseWS.CLOSED = 3;

const sandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  CSS: { escape: (s) => s },
  Date: { now: () => nowMs },
  Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set,
  setTimeout, clearTimeout,
  requestAnimationFrame: (cb) => { rafCb = cb; return 1; },
  MutationObserver: class { observe() {} },
  PerformanceObserver: class {
    constructor(cb) { perfCb = cb; }
    observe() {}
  },
  WebSocket: BaseWS,
  indexedDB: fakeIndexedDB,
  localStorage: {
    get length() { return lsMap.size; },
    key: (i) => Array.from(lsMap.keys())[i],
    getItem: (k) => lsMap.get(k) ?? null,
    setItem: (k, v) => lsMap.set(k, String(v)),
  },
  sessionStorage: {
    get length() { return ssMap.size; },
    key: (i) => Array.from(ssMap.keys())[i],
    getItem: (k) => ssMap.get(k) ?? null,
    setItem: (k, v) => ssMap.set(k, String(v)),
    removeItem: (k) => ssMap.delete(k),
  },
  document: doc,
  location: { href: 'http://127.0.0.1:8000/', origin: 'http://127.0.0.1:8000', reload: () => {} },
  scrollX: 12, scrollY: 34,
  scrollTo: (x, y) => { sandbox.scrollX = x; sandbox.scrollY = y; },
  addEventListener: () => {},
  __HGB_EXEC_STATE__: { step: 7, mode: 'autonomous' },
  browser: {
    runtime: {
      sendMessage: (m) => { if (m && m.hagibis_event) emitted.push(m); },
      onMessage: { addListener: (fn) => { messageHandler = fn; } },
    },
  },
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

vm.runInNewContext(code, sandbox);

(async () => {
  // 1. WebSocket frame inspector preserves instanceof + static constants + bounds preview
  const ws = new sandbox.WebSocket('ws://127.0.0.1:9999/stream');
  assert.strictEqual(ws instanceof BaseWS, true);
  assert.strictEqual(sandbox.WebSocket.OPEN, 1);
  ws.send('x'.repeat(500));
  ws._emitMsg('hello-from-server');
  const wsEvs = emitted.filter((e) => e.hagibis_event === 'ws_frame');
  assert.ok(wsEvs.length >= 2, 'Expected out+in ws_frame events');
  assert.ok(wsEvs[0].data.preview.length <= 256, 'Preview must be <= 256 chars');
  assert.strictEqual(wsEvs[0].data.direction, 'out');
  assert.strictEqual(wsEvs[1].data.direction, 'in');

  // 2. Layout thrash CLS + jank frame gap
  assert.ok(typeof perfCb === 'function', 'PerformanceObserver registered');
  perfCb({ getEntries: () => [{ hadRecentInput: false, value: 0.22 }] });
  if (rafCb) {
    const first = rafCb;
    nowMs = 1000;
    first(1000);
    nowMs = 1120;
    if (rafCb) rafCb(1120);
  }
  await new Promise((r) => setTimeout(r, 350));
  const ltEvs = emitted.filter((e) => e.hagibis_event === 'layout_thrash');
  assert.ok(ltEvs.length >= 1, 'Expected layout_thrash emission');

  // 3. Async IndexedDB export + password exclusion + activeElement/caret/execState
  const exportedPromise = messageHandler({ type: 'hagibis_export_dom_state' }, {}, () => {});
  assert.ok(exportedPromise && typeof exportedPromise.then === 'function', 'Export must return Promise');
  const exported = await exportedPromise;
  assert.strictEqual(exported.origin, 'http://127.0.0.1:8000');
  assert.deepStrictEqual(exported.indexedDB.appdb.stores.items, [{ id: 1, label: 'alpha' }]);
  assert.strictEqual(exported.form.fields.length, 1);
  assert.strictEqual(exported.form.fields[0].key, '#username');
  assert.strictEqual(JSON.stringify(exported.form).includes('SECRET_123'), false);
  assert.strictEqual(exported.form.activeElementSelector, '#username');
  assert.strictEqual(exported.form.selectionStart, 2);
  assert.strictEqual(exported.form.selectionEnd, 5);
  assert.deepStrictEqual(exported.form.execState, { step: 7, mode: 'autonomous' });

  // 4. Async IndexedDB import + state restore
  userInput.value = '';
  sandbox.__HGB_EXEC_STATE__ = {};
  delete idbData.importeddb;
  const impPromise = messageHandler({
    type: 'hagibis_import_dom_state',
    dom_state: {
      localStorage: { theme: 'solar' },
      sessionStorage: { tab: '9' },
      indexedDB: { importeddb: { version: 1, stores: { docs: [{ id: 42, title: 'restored' }] } } },
      form: exported.form,
    },
  }, {}, () => {});
  assert.ok(impPromise && typeof impPromise.then === 'function', 'Import must return Promise');
  const impRes = await impPromise;
  assert.strictEqual(impRes.restored, true);
  assert.strictEqual(userInput.value, 'alice');
  assert.strictEqual(lsMap.get('theme'), 'solar');
  assert.strictEqual(ssMap.get('tab'), '9');
  assert.deepStrictEqual(idbData.importeddb.docs, [{ id: 42, title: 'restored' }]);
  assert.deepStrictEqual(sandbox.__HGB_EXEC_STATE__, { step: 7, mode: 'autonomous' });
  console.log('NODE_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = subprocess.run([node_bin, "-e", vm_script, str(cb_path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn("NODE_VM_OK", res.stdout)

    def test_13_live_headless_firefox_bidi_canvas_shadow_session_and_self_healing(self) -> None:
        # 1. Fail-closed Marionette chrome context guard against mock loopback server
        async def _check_marionette_context_guard() -> Tuple[str, str, List[Tuple[str, Dict[str, Any]]]]:
            seen: List[Tuple[str, Dict[str, Any]]] = []
            state = {"ctx": "content"}

            async def _handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                _write_marionette_packet(w, {"applicationType": "gecko", "marionetteProtocol": 3})
                await w.drain()
                try:
                    while True:
                        pkt = await _read_marionette_packet(r)
                        _, mid, cmd, params = pkt
                        seen.append((cmd, dict(params or {})))
                        if cmd == "WebDriver:NewSession":
                            _write_marionette_packet(w, [1, mid, None, {"sessionId": "ctx-guard"}])
                        elif cmd == "Marionette:GetContext":
                            _write_marionette_packet(w, [1, mid, None, {"value": state["ctx"]}])
                        elif cmd == "Marionette:SetContext":
                            state["ctx"] = str((params or {}).get("value", "content"))
                            _write_marionette_packet(w, [1, mid, None, {"value": None}])
                        else:
                            _write_marionette_packet(w, [1, mid, None, {"value": None}])
                        await w.drain()
                except (asyncio.IncompleteReadError, ConnectionError):
                    pass
                finally:
                    w.close()

            srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
            port = int(srv.sockets[0].getsockname()[1])
            try:
                cli = MarionetteClient("127.0.0.1", port, timeout=5.0)
                await cli.connect()
                await cli.new_session()
                initial = await cli.get_context()
                with self.assertRaises(ValueError):
                    await cli.set_context("invalid")
                with self.assertRaises(PermissionError):
                    await cli.set_context("chrome")
                await cli.set_context("chrome", allow_chrome=True)
                after = await cli.get_context()
                await cli.set_context("content")
                await cli.delete_session()
                await cli.close()
                return initial, after, seen
            finally:
                srv.close()
                await srv.wait_closed()

        initial_ctx, after_ctx, m3_seen = asyncio.run(_check_marionette_context_guard())
        self.assertEqual(initial_ctx, "content")
        self.assertEqual(after_ctx, "chrome")
        set_calls = [p for cmd, p in m3_seen if cmd == "Marionette:SetContext"]
        self.assertEqual(set_calls, [{"value": "chrome"}, {"value": "content"}])

        if not shutil.which("firefox"):
            self.skipTest("Mozilla Firefox not installed on PATH")

        # 2. Local loopback HTTP fixture + live workspace dir
        ff_base = Path.home() / ".hgb" / "firefox_profile"
        ff_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="hgb-live-bidi-", dir=str(ff_base)) as td:
            td_path = Path(td)
            ws_root = td_path / "ws"
            ws_root.mkdir()
            app_js = ws_root / "app.js"
            app_js.write_text("const user = null; const v = user.name;\n", encoding="utf-8")

            index_html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>HGB_BIDI_LIVE</title>"
                "<style>html,body{margin:0;padding:0;overflow:hidden;}</style></head><body>"
                "<canvas id='paint' width='120' height='80' style='display:block;border:0;margin:0;padding:0'></canvas>"
                "<div id='shadow-host'></div>"
                "<iframe srcdoc=\"<button id='frame-btn'>IN_FRAME</button>\"></iframe>"
                "<script>"
                "localStorage.setItem('hgb_sess_key', 'live_ok');"
                "const host = document.getElementById('shadow-host');"
                "const sr = host.attachShadow({ mode: 'open' });"
                "const sb = document.createElement('button');"
                "sb.id = 'shadow-btn'; sb.textContent = 'PIERCED'; sr.appendChild(sb);"
                "const c = document.getElementById('paint');"
                "const ctx = c.getContext('2d');"
                "ctx.strokeStyle = '#ff0000'; ctx.lineWidth = 20; ctx.lineCap = 'round'; ctx.lineJoin = 'round';"
                "let drawing = false;"
                "c.addEventListener('pointerdown', (e) => {"
                "  const r = c.getBoundingClientRect(); drawing = true;"
                "  ctx.beginPath(); ctx.moveTo(e.clientX - r.left, e.clientY - r.top);"
                "});"
                "c.addEventListener('pointermove', (e) => {"
                "  if (!drawing) return; const r = c.getBoundingClientRect();"
                "  ctx.lineTo(e.clientX - r.left, e.clientY - r.top); ctx.stroke();"
                "});"
                "window.addEventListener('pointerup', () => { drawing = false; });"
                "</script></body></html>"
            ).encode("utf-8")

            broken_html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>BROKEN</title></head>"
                "<body><script src='/app.js'></script></body></html>"
            ).encode("utf-8")

            class _LiveHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    req_path = self.path.split("?", 1)[0]
                    if req_path == "/":
                        body, ctype = index_html, "text/html; charset=utf-8"
                    elif req_path == "/broken":
                        body, ctype = broken_html, "text/html; charset=utf-8"
                    elif req_path == "/app.js":
                        body, ctype = app_js.read_bytes(), "application/javascript; charset=utf-8"
                    elif req_path == "/favicon.ico":
                        self.send_response(204)
                        self.end_headers()
                        return
                    else:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, _fmt: str, *_args: Any) -> None:
                    return

            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LiveHandler)
            http_port = int(httpd.server_address[1])
            http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            http_thread.start()

            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="headless",
                    workspace_root=ws_root,
                    profile_dir=td_path / "profile",
                    ws_port=0,
                    unix_socket_path=td_path / "daemon.sock",
                    marionette_port=_free_tcp_port(),
                    remote_debugging_port=_free_tcp_port(),
                    session_store_dir=td_path / "sessions",
                    health_check_wait_s=0.05,
                )
            )
            outcome_ev = threading.Event()
            hmr_ev = threading.Event()
            captured_events: Dict[str, Dict[str, Any]] = {}

            def _on_outcome(env: Dict[str, Any]) -> None:
                captured_events["healing.outcome"] = env.get("payload", env)
                outcome_ev.set()

            def _on_hmr(env: Dict[str, Any]) -> None:
                captured_events["firefox.hmr.apply"] = env.get("payload", env)
                hmr_ev.set()

            daemon.ipc_bus.subscribe("healing.outcome", _on_outcome)
            daemon.ipc_bus.subscribe("firefox.hmr.apply", _on_hmr)

            try:
                daemon.start()
                st = daemon.status()
                self.assertTrue(st["bidi_relay_active"])
                self.assertTrue(bool(st["bidi_session_id"]))
                self.assertTrue(st["watchdog_active"])

                loop = daemon.ipc_bus._loop
                assert loop is not None and daemon.bidi_client is not None
                bidi = daemon.bidi_client

                async def _interact_canvas_and_dom() -> Tuple[str, bool, str, Dict[str, Any]]:
                    tree = await bidi.get_tree()
                    ctx = str(tree[0]["context"])
                    await bidi.navigate(ctx, f"http://127.0.0.1:{http_port}/", allow_local_dev=True)
                    await bidi.draw_canvas_path(
                        ctx, "#paint", [(0.15, 0.5), (0.85, 0.5)], steps_per_segment=6
                    )
                    red_hit = False
                    for scan_y in range(25, 56, 3):
                        px = await bidi.read_canvas_pixel(ctx, "#paint", 60, scan_y)
                        r, g, b, a = px["rgba"]
                        if r > 200 and g < 60 and b < 60 and a == 255:
                            red_hit = True
                            break
                    snap_url = await bidi.snapshot_canvas_data_url(ctx, "#paint")
                    deep = await bidi.query_deep_browsing_contexts("button")
                    return ctx, red_hit, snap_url, deep

                ctx_id, red_hit, snap_url, deep = asyncio.run_coroutine_threadsafe(
                    _interact_canvas_and_dom(), loop
                ).result(timeout=25.0)
                self.assertTrue(red_hit, "Expected red stroke pixels on canvas after BiDi pointer path")
                self.assertTrue(snap_url.startswith("data:image/png;base64,"))
                btn_ids = {m.get("id") for m in deep.get("matches", [])}
                self.assertIn("shadow-btn", btn_ids)
                self.assertIn("frame-btn", btn_ids)

                # Encrypted live session export
                snap_path = daemon.export_live_session("live_smoke", ["127.0.0.1"], context=ctx_id)
                self.assertTrue(snap_path.is_file())
                self.assertEqual(stat.S_IMODE(snap_path.stat().st_mode), 0o600)
                loaded_snap = daemon.session_cloner.load_snapshot(snap_path)
                origin_key = f"http://127.0.0.1:{http_port}"
                self.assertIn(origin_key, loaded_snap.local_storage)
                self.assertEqual(loaded_snap.local_storage[origin_key].get("hgb_sess_key"), "live_ok")

                # Navigate to /broken -> live BiDi error triggers non-blocking self-healing
                asyncio.run_coroutine_threadsafe(
                    bidi.navigate(ctx_id, f"http://127.0.0.1:{http_port}/broken", allow_local_dev=True),
                    loop,
                ).result(timeout=15.0)

                self.assertTrue(outcome_ev.wait(timeout=5.0), "Timed out waiting for live healing.outcome event")
                self.assertTrue(hmr_ev.wait(timeout=2.0), "Timed out waiting for live firefox.hmr.apply event")
                self.assertEqual(captured_events["healing.outcome"]["final_state"], HealingState.HEALTH_VERIFIED.value)
                self.assertTrue(captured_events["firefox.hmr.apply"]["preserve_state"])
                self.assertIn("user?.name", app_js.read_text(encoding="utf-8"))
            finally:
                daemon.stop()
                httpd.shutdown()
                httpd.server_close()

    def test_14_phase1_foundation_manifest_background_tabs_and_native_host_queue(self) -> None:
        import types
        from unittest import mock
        from bridge.native_messaging_host import NativeMessagingBridge

        # 1. Manifest V3 permissions & host_permissions checks (never include Chrome-only "debugger")
        manifest = json.loads((_REPO_ROOT / "bridge" / "extension" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        perms = set(manifest["permissions"])
        for req_perm in (
            "activeTab",
            "scripting",
            "webNavigation",
            "webRequest",
            "tabs",
            "cookies",
            "storage",
            "alarms",
            "nativeMessaging",
        ):
            self.assertIn(req_perm, perms)
        self.assertNotIn("debugger", perms)
        self.assertIn("<all_urls>", manifest["host_permissions"])

        # 2. Live NativeMessagingBridge + LocalIpcBus over AF_UNIX (ping/pong echo + offline queue & auto-flush)
        async def _verify_native_bridge() -> None:
            with tempfile.TemporaryDirectory(prefix="hgb-nm-q-") as td:
                sock_path = Path(td) / "bridge.sock"
                in_r, in_w = os.pipe()
                out_r, out_w = os.pipe()
                in_reader = os.fdopen(in_r, "rb", buffering=0)
                in_writer = os.fdopen(in_w, "wb", buffering=0)
                out_reader = os.fdopen(out_r, "rb", buffering=0)
                out_writer = os.fdopen(out_w, "wb", buffering=0)

                bus: LocalIpcBus | None = None
                run_task: asyncio.Task[None] | None = None
                flushed_events: List[Dict[str, Any]] = []
                flushed_ev = asyncio.Event()
                loop = asyncio.get_running_loop()

                def _on_queued(env: Dict[str, Any]) -> None:
                    flushed_events.append(env)
                    loop.call_soon_threadsafe(flushed_ev.set)

                try:
                    bridge = NativeMessagingBridge(unix_sock_path=sock_path)
                    with (
                        mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=in_reader)),
                        mock.patch.object(sys, "stdout", types.SimpleNamespace(buffer=out_writer)),
                        mock.patch.object(sys, "argv", ["native_messaging_host.py"]),
                    ):
                        run_task = asyncio.create_task(bridge.run())

                        hello = await asyncio.wait_for(
                            asyncio.to_thread(read_native_message, out_reader),
                            timeout=3.0,
                        )
                        self.assertEqual(hello["type"], "host_ready")

                        # Ping/pong correlation
                        await asyncio.to_thread(
                            write_native_message,
                            in_writer,
                            {"type": "ping", "request_id": "req-ping-1", "client_ts_ms": 1700000000123},
                        )
                        pong = await asyncio.wait_for(
                            asyncio.to_thread(read_native_message, out_reader),
                            timeout=3.0,
                        )
                        self.assertEqual(pong["type"], "pong")
                        self.assertEqual(pong["request_id"], "req-ping-1")
                        self.assertEqual(pong["client_ts_ms"], 1700000000123)
                        self.assertIsInstance(pong["host_ts_ms"], int)
                        self.assertIsInstance(pong["ts_ms"], int)

                        # Offline event queued into _pending_to_ipc (LocalIpcBus not started yet)
                        await asyncio.to_thread(
                            write_native_message,
                            in_writer,
                            {"type": "tab_created", "tab_id": 7, "url": "http://127.0.0.1:8080/"},
                        )
                        status = await asyncio.wait_for(
                            asyncio.to_thread(read_native_message, out_reader),
                            timeout=3.0,
                        )
                        self.assertEqual(status["type"], "bridge_status")
                        self.assertFalse(status["ipc_connected"])
                        self.assertEqual(status["queued_type"], "tab_created")
                        self.assertEqual(status["queued_count"], 1)
                        self.assertEqual(len(bridge._pending_to_ipc), 1)

                        # Start LocalIpcBus now -> queued item flushes automatically onto firefox.ext.tab_created
                        bus = LocalIpcBus(
                            ws_host="127.0.0.1",
                            ws_port=0,
                            unix_socket_path=sock_path,
                            bearer_token=secrets.token_urlsafe(32),
                        )
                        bus.subscribe("firefox.ext.tab_created", _on_queued)
                        await bus.start()

                        await asyncio.wait_for(flushed_ev.wait(), timeout=5.0)
                        self.assertEqual(len(flushed_events), 1)
                        self.assertEqual(flushed_events[0]["topic"], "firefox.ext.tab_created")
                        self.assertEqual(flushed_events[0]["payload"]["tab_id"], 7)
                        self.assertEqual(len(bridge._pending_to_ipc), 0)

                        in_writer.close()
                        await asyncio.wait_for(run_task, timeout=3.0)
                finally:
                    if run_task is not None and not run_task.done():
                        run_task.cancel()
                        await asyncio.gather(run_task, return_exceptions=True)
                    if bus is not None:
                        await bus.stop()
                    for strm in (in_writer, in_reader, out_writer, out_reader):
                        try:
                            strm.close()
                        except OSError:
                            pass

        asyncio.run(_verify_native_bridge())

        # 3. Node.js VM harness verifying background.js reconnect queue, tab commands, ping/pong & lifecycle telemetry
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary not available on PATH")

        bg_path = _REPO_ROOT / "bridge" / "extension" / "background.js"
        chk = subprocess.run([node_bin, "--check", str(bg_path)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const code = fs.readFileSync(process.argv[1], 'utf8');
const posted = [];
const timers = [];
let connectCalls = 0;
let portMsgListener = null;
let portDisconnectListener = null;
const tabListeners = {};
const webNavListeners = {};
const tabsDb = [
  { id: 1, windowId: 10, index: 0, active: true, url: 'http://127.0.0.1:8000/', title: 'Home', status: 'complete' },
];
let nextTabId = 2;

function makeEventRegistry(store, key) {
  return {
    addListener: (fn) => { store[key] = fn; },
  };
}

const sandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  Date: { now: () => 1700000005000 },
  JSON, Array, Object, String, Number, Boolean, Promise, Map, Set,
  setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; },
  clearTimeout: () => {},
  browser: {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: '0.1.0' }),
      connectNative: () => {
        connectCalls += 1;
        if (connectCalls === 1) {
          throw new Error('host unavailable');
        }
        return {
          postMessage: (m) => { posted.push(m); },
          disconnect: () => {},
          onDisconnect: { addListener: (fn) => { portDisconnectListener = fn; } },
          onMessage: { addListener: (fn) => { portMsgListener = fn; } },
        };
      },
      onMessage: { addListener: () => {} },
    },
    tabs: {
      query: async () => tabsDb.slice(),
      create: async (opts) => {
        const t = {
          id: nextTabId++,
          windowId: 10,
          index: tabsDb.length,
          active: opts.active !== false,
          url: opts.url || 'about:blank',
          title: 'Created',
          status: 'loading',
        };
        tabsDb.push(t);
        return t;
      },
      update: async (id, opts) => {
        const t = tabsDb.find((x) => x.id === id);
        if (!t) throw new Error('missing tab');
        if (opts.active !== undefined) t.active = Boolean(opts.active);
        if (opts.url !== undefined) t.url = opts.url;
        return t;
      },
      remove: async (id) => {
        const idx = tabsDb.findIndex((x) => x.id === id);
        if (idx >= 0) tabsDb.splice(idx, 1);
      },
      onCreated: makeEventRegistry(tabListeners, 'onCreated'),
      onRemoved: makeEventRegistry(tabListeners, 'onRemoved'),
      onActivated: makeEventRegistry(tabListeners, 'onActivated'),
      onUpdated: makeEventRegistry(tabListeners, 'onUpdated'),
    },
    webNavigation: {
      onCommitted: makeEventRegistry(webNavListeners, 'onCommitted'),
      onCompleted: makeEventRegistry(webNavListeners, 'onCompleted'),
      onErrorOccurred: makeEventRegistry(webNavListeners, 'onErrorOccurred'),
    },
    webRequest: {
      onBeforeRequest: { addListener: () => {} },
      onCompleted: { addListener: () => {} },
      onErrorOccurred: { addListener: () => {} },
    },
    cookies: { getAll: async () => [], set: async () => {} },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};

vm.runInNewContext(code, sandbox);

(async () => {
  // 1. Disconnected: emit event -> buffered in pendingEvents, not posted yet
  assert.strictEqual(connectCalls, 1);
  assert.strictEqual(posted.length, 0);
  const rawCreated = { id: 99, windowId: 10, index: 1, active: false, url: 'http://127.0.0.1/q', title: 'Q', status: 'loading' };
  tabListeners.onCreated(rawCreated);
  assert.strictEqual(posted.length, 0);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(rawCreated, 'protocol_version'), false);

  // Trigger reconnect timer -> extension_hello + flushed pendingEvents with protocol_version
  assert.ok(timers.length >= 1, 'Expected reconnect timer');
  timers.shift().fn();
  assert.strictEqual(connectCalls, 2);
  assert.strictEqual(posted.length, 2);
  assert.strictEqual(posted[0].type, 'extension_hello');
  assert.strictEqual(posted[0].protocol_version, 'hgb-ff-mv3-v1');
  assert.strictEqual(posted[1].type, 'tab_created');
  assert.strictEqual(posted[1].protocol_version, 'hgb-ff-mv3-v1');
  assert.strictEqual(posted[1].tab_id, 99);

  // 2. IPC commands: ping, tab_list, tab_create, tab_activate, tab_navigate, tab_close
  posted.length = 0;
  const runCmd = (cmd, extra) => {
    portMsgListener({ type: 'ipc_command', topic: `firefox.cmd.${cmd}`, payload: { command: cmd, ...extra } });
    return new Promise((r) => setImmediate(r));
  };

  await runCmd('ping', { request_id: 'r-ping', client_ts_ms: 4242 });
  assert.strictEqual(posted[posted.length - 1].type, 'pong');
  assert.strictEqual(posted[posted.length - 1].request_id, 'r-ping');
  assert.strictEqual(posted[posted.length - 1].client_ts_ms, 4242);
  assert.strictEqual(posted[posted.length - 1].host_ts_ms, 1700000005000);
  assert.strictEqual(posted[posted.length - 1].protocol_version, 'hgb-ff-mv3-v1');

  await runCmd('tab_list', { request_id: 'r-list' });
  const listRes = posted[posted.length - 1];
  assert.strictEqual(listRes.type, 'tab_list_result');
  assert.strictEqual(listRes.request_id, 'r-list');
  assert.strictEqual(listRes.tabs.length, 1);

  await runCmd('tab_create', { request_id: 'r-create', url: 'http://127.0.0.1/new', active: false });
  const createRes = posted[posted.length - 1];
  assert.strictEqual(createRes.type, 'tab_create_result');
  assert.strictEqual(createRes.request_id, 'r-create');
  assert.strictEqual(createRes.tab.url, 'http://127.0.0.1/new');
  assert.strictEqual(createRes.tab.active, false);
  const createdId = createRes.tab.id;

  await runCmd('tab_activate', { request_id: 'r-act', tab_id: createdId });
  const actRes = posted[posted.length - 1];
  assert.strictEqual(actRes.type, 'tab_activate_result');
  assert.strictEqual(actRes.request_id, 'r-act');
  assert.strictEqual(actRes.tab.active, true);

  await runCmd('tab_navigate', { request_id: 'r-nav', tab_id: createdId, url: 'http://127.0.0.1/nav' });
  const navRes = posted[posted.length - 1];
  assert.strictEqual(navRes.type, 'tab_navigate_result');
  assert.strictEqual(navRes.request_id, 'r-nav');
  assert.strictEqual(navRes.tab.url, 'http://127.0.0.1/nav');

  await runCmd('tab_close', { request_id: 'r-close', tab_id: createdId });
  const closeRes = posted[posted.length - 1];
  assert.strictEqual(closeRes.type, 'tab_close_result');
  assert.strictEqual(closeRes.request_id, 'r-close');
  assert.strictEqual(closeRes.tab_id, createdId);
  assert.strictEqual(closeRes.closed, true);

  // 3. Lifecycle telemetry: tabs & webNavigation
  posted.length = 0;
  tabListeners.onCreated({ id: 5, windowId: 10, index: 1, active: true, url: 'http://127.0.0.1/5', title: 'Five', status: 'loading' });
  tabListeners.onActivated({ tabId: 5, windowId: 10, previousTabId: 1 });
  tabListeners.onUpdated(5, { audible: true }, { url: 'http://127.0.0.1/5', title: 'Five', status: 'loading' }); // ignored
  tabListeners.onUpdated(5, { title: 'Five Ready' }, { url: 'http://127.0.0.1/5', title: 'Five Ready', status: 'complete' });
  tabListeners.onRemoved(5, { windowId: 10, isWindowClosing: false });
  webNavListeners.onCommitted({ tabId: 5, frameId: 0, url: 'http://127.0.0.1/5', transitionType: 'typed' });
  webNavListeners.onCompleted({ tabId: 5, frameId: 0, url: 'http://127.0.0.1/5' });
  webNavListeners.onErrorOccurred({ tabId: 5, frameId: 0, url: 'http://127.0.0.1/5', error: 'NS_ERROR_ABORT' });

  const types = posted.map((m) => m.type);
  assert.deepStrictEqual(types, [
    'tab_created',
    'tab_activated',
    'tab_updated',
    'tab_removed',
    'webnav_committed',
    'webnav_completed',
    'webnav_error',
  ]);
  for (const m of posted) {
    assert.strictEqual(m.protocol_version, 'hgb-ff-mv3-v1');
  }
  console.log('BG_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = subprocess.run([node_bin, "-e", vm_script, str(bg_path)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn("BG_VM_OK", res.stdout)

    def test_15_full_capacity_5phase_e2e_dashboard_form_and_recovery(self) -> None:
        # 1. GeckodriverClient loopback-only guard
        with self.assertRaises(ValueError):
            GeckodriverClient(host="0.0.0.0", port=4444)

        # 2. Marionette window management packet verification
        async def _check_window_methods() -> Tuple[List[str], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
            seen_cmds: List[Tuple[str, Dict[str, Any]]] = []

            async def _handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                _write_marionette_packet(writer, {"applicationType": "gecko", "marionetteProtocol": 3})
                await writer.drain()
                try:
                    while True:
                        len_buf = bytearray()
                        while True:
                            ch = await reader.readexactly(1)
                            if ch == b":":
                                break
                            len_buf.extend(ch)
                        body = await reader.readexactly(int(len_buf.decode("ascii")))
                        _t, mid, name, params = json.loads(body.decode("utf-8"))
                        seen_cmds.append((name, params))
                        if name == "WebDriver:GetWindowHandles":
                            res: Any = ["win-1", "win-2"]
                        elif name == "WebDriver:SwitchToWindow":
                            res = {"value": None}
                        elif name == "WebDriver:GetWindowRect":
                            res = {"x": 10, "y": 20, "width": 1024, "height": 768}
                        elif name == "WebDriver:SetWindowRect":
                            res = {"x": params.get("x", 10), "y": params.get("y", 20), "width": params.get("width", 1024), "height": params.get("height", 768)}
                        elif name == "WebDriver:MaximizeWindow":
                            res = {"x": 0, "y": 0, "width": 1920, "height": 1080}
                        else:
                            res = {}
                        _write_marionette_packet(writer, [1, mid, None, res])
                        await writer.drain()
                except (asyncio.IncompleteReadError, ConnectionError):
                    pass
                finally:
                    writer.close()

            srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            mc = MarionetteClient("127.0.0.1", port, timeout=5.0)
            try:
                await mc.connect()
                handles = await mc.get_window_handles()
                await mc.switch_to_window("win-2")
                rect = await mc.get_window_rect()
                new_rect = await mc.set_window_rect(width=1280, height=720)
                max_rect = await mc.maximize_window()
                return handles, rect, new_rect, max_rect
            finally:
                await mc.close()
                srv.close()
                await srv.wait_closed()

        handles, rect, new_rect, max_rect = asyncio.run(_check_window_methods())
        self.assertEqual(handles, ["win-1", "win-2"])
        self.assertEqual(rect["width"], 1024)
        self.assertEqual(new_rect["width"], 1280)
        self.assertEqual(max_rect["height"], 1080)

        # 3. Node.js VM harness for Agent 2 new background.js & content_bridge.js APIs
        node_bin = shutil.which("node")
        if node_bin:
            bg_path = _REPO_ROOT / "bridge" / "extension" / "background.js"
            cb_path = _REPO_ROOT / "bridge" / "extension" / "content_bridge.js"
            vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const bgCode = fs.readFileSync(process.argv[1], 'utf8');
const cbCode = fs.readFileSync(process.argv[2], 'utf8');

// --- content_bridge.js checks ---
const cbEmitted = [];
let cbOnMsg = null;
const pwEl = {
  nodeType: 1, tagName: 'INPUT', id: 'pw-field', name: 'pw', value: 'SUPER_SECRET',
  disabled: false, classList: { length: 0 }, parentElement: null,
  getAttribute: (a) => (a === 'type' ? 'password' : null),
  getBoundingClientRect: () => ({ left: 10, top: 10, right: 110, bottom: 30, x: 10, y: 10, width: 100, height: 20 }),
  matches: () => true,
  querySelectorAll: () => [],
  dispatchEvent: () => true,
};
const btnEl = {
  nodeType: 1, tagName: 'BUTTON', id: 'go-btn', name: 'go', value: '', innerText: 'Go',
  disabled: false, classList: { length: 0 }, parentElement: null,
  getAttribute: () => null,
  getBoundingClientRect: () => ({ left: 10, top: 40, right: 90, bottom: 70, x: 10, y: 40, width: 80, height: 30 }),
  matches: () => true,
  querySelectorAll: () => [],
  dispatchEvent: function (ev) { this._events.push(ev.type); return true; },
  _events: [],
};
const doc = {
  title: 'Test',
  documentElement: { outerHTML: '<html></html>' },
  head: { appendChild: () => {} },
  activeElement: null,
  querySelectorAll: (sel) => (sel === 'input, textarea, select' ? [pwEl] : [pwEl, btnEl]),
  querySelector: (sel) => (sel === '#pw-field' ? pwEl : (sel === '#go-btn' ? btnEl : null)),
  getElementById: (id) => (id === 'pw-field' ? pwEl : (id === 'go-btn' ? btnEl : null)),
  elementFromPoint: () => btnEl,
  createElement: () => ({ id: '', textContent: '' }),
};
const fakeResponse = class {
  constructor(body, init) { this.body = body; this.status = (init && init.status) || 200; this.headers = (init && init.headers) || {}; this.ok = this.status < 400; }
  clone() { return this; }
  async text() { return String(this.body || ''); }
  async json() { return JSON.parse(String(this.body || '{}')); }
};
const cbSandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  CSS: { escape: (s) => s },
  Date: { now: () => 1700000009000 },
  Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout, clearTimeout,
  innerWidth: 1024, innerHeight: 768, scrollX: 0, scrollY: 0,
  scrollTo: () => {}, scrollBy: () => {},
  getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto', position: 'static', zIndex: 'auto', color: 'rgb(0,0,0)', backgroundColor: 'rgb(255,255,255)', fontSize: '14px' }),
  MouseEvent: class { constructor(t) { this.type = t; } },
  PointerEvent: class { constructor(t) { this.type = t; } },
  KeyboardEvent: class { constructor(t) { this.type = t; } },
  InputEvent: class { constructor(t) { this.type = t; } },
  Event: class { constructor(t) { this.type = t; } },
  Response: fakeResponse,
  fetch: async () => new fakeResponse('origin', { status: 200 }),
  MutationObserver: class { observe() {} },
  document: doc,
  location: { href: 'http://127.0.0.1:9000/', origin: 'http://127.0.0.1:9000', reload: () => {} },
  addEventListener: () => {},
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: {
    runtime: {
      sendMessage: (m) => { if (m && m.hagibis_event) cbEmitted.push(m); },
      onMessage: { addListener: (fn) => { cbOnMsg = fn; } },
    },
  },
};
cbSandbox.window = cbSandbox; cbSandbox.globalThis = cbSandbox; cbSandbox.self = cbSandbox;
vm.runInNewContext(cbCode, cbSandbox);

// --- background.js checks ---
const posted = [];
let bgPortMsg = null;
const bgSandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  Date: { now: () => 1700000009000 },
  JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, Function,
  setTimeout: () => 1, clearTimeout: () => {},
  browser: {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: '0.1.0' }),
      connectNative: () => ({
        postMessage: (m) => posted.push(m),
        disconnect: () => {},
        onDisconnect: { addListener: () => {} },
        onMessage: { addListener: (fn) => { bgPortMsg = fn; } },
      }),
      onMessage: { addListener: () => {} },
    },
    tabs: {
      query: async () => [{ id: 7, windowId: 1, index: 0, active: true, url: 'http://127.0.0.1:9000/', title: 'Test', status: 'complete' }],
      sendMessage: async (_tabId, msg) => {
        let out = null;
        const ret = cbOnMsg(msg, {}, (r) => { out = r; });
        return ret && typeof ret.then === 'function' ? await ret : out;
      },
    },
    scripting: {
      executeScript: async (opts) => [{ result: opts.func(...(opts.args || [])) }],
    },
    windows: {
      getAll: async () => [{ id: 1, focused: true }],
      create: async (opts) => ({ id: 2, focused: Boolean(opts.focused) }),
      update: async (id, opts) => ({ id, focused: Boolean(opts.focused) }),
      remove: async () => {},
    },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSandbox);

(async () => {
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.exec_script', payload: { command: 'exec_script', request_id: 'r1', code: 'return 6 * 7;', world: 'MAIN' } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.window_list', payload: { command: 'window_list', request_id: 'r2' } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.window_create', payload: { command: 'window_create', request_id: 'r3', url: 'about:blank' } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.get_computed_style', payload: { command: 'get_computed_style', request_id: 'r4', selector: '#go-btn' } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.dispatch_synthetic_event', payload: { command: 'dispatch_synthetic_event', request_id: 'r5', selector: '#go-btn', event_kind: 'click' } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.get_semantic_dom', payload: { command: 'get_semantic_dom', request_id: 'r6', max_nodes: 20 } });
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.set_network_mock', payload: { command: 'set_network_mock', request_id: 'r7', mock: { url_pattern: '/api/demo', status: 201, body: '{"ok":true}' } } });
  await new Promise((r) => setTimeout(r, 80));

  const byReq = new Map(posted.filter((m) => m.request_id).map((m) => [m.request_id, m]));
  const r1Val = byReq.get('r1').results[0].result;
  assert.strictEqual(typeof r1Val === 'object' ? r1Val.value : r1Val, 42);
  assert.strictEqual(byReq.get('r2').windows.length, 1);
  assert.strictEqual(byReq.get('r3').window.id, 2);
  assert.strictEqual(byReq.get('r4').result.found, true);
  assert.strictEqual(byReq.get('r5').result.ok, true);
  assert.ok(btnEl._events.includes('click'));
  const sem = byReq.get('r6').result;
  assert.ok(sem.nodes.length >= 2);
  assert.strictEqual(JSON.stringify(sem).includes('SUPER_SECRET'), false);
  assert.strictEqual(byReq.get('r7').result.ok, true);

  const mockResp = await cbSandbox.fetch('http://127.0.0.1:9000/api/demo');
  assert.strictEqual(mockResp.status, 201);
  assert.strictEqual(await mockResp.text(), '{"ok":true}');
  assert.ok(cbEmitted.some((e) => e.hagibis_event === 'ajax_activity' && e.data.mocked === true));
  console.log('AGENT2_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            res = subprocess.run([node_bin, "-e", vm_script, str(bg_path), str(cb_path)], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("AGENT2_VM_OK", res.stdout)

        # 4. Full 5-Phase Live Headless Firefox 159.0.1 E2E Dashboard + Wizard + Mock + Failure Recovery
        ff_base = Path.home() / ".hgb" / "firefox_profile"
        ff_base.mkdir(parents=True, exist_ok=True)
        with DashboardDemoServer() as demo_srv, tempfile.TemporaryDirectory(prefix="hgb-e2e-5p-", dir=str(ff_base)) as td:
            td_path = Path(td)
            ws_root = td_path / "ws"
            ws_root.mkdir()
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="headless",
                    workspace_root=ws_root,
                    profile_dir=td_path / "profile",
                    ws_port=0,
                    unix_socket_path=td_path / "daemon.sock",
                    marionette_port=_free_tcp_port(),
                    remote_debugging_port=_free_tcp_port(),
                    session_store_dir=td_path / "sessions",
                    auto_heal=False,
                )
            )
            failure_events: List[Dict[str, Any]] = []
            daemon.ipc_bus.subscribe("firefox.action.failure", lambda env: failure_events.append(env.get("payload", env)))
            daemon.start()
            try:
                assert daemon.bidi_client is not None
                assert daemon.ipc_bus._loop is not None

                async def _run_scenario() -> Dict[str, Any]:
                    engine = HagibisActionEngine(daemon.bidi_client, ipc_bus=daemon.ipc_bus)
                    return await run_e2e_dashboard_scenario(engine, demo_srv.base_url)

                report = asyncio.run_coroutine_threadsafe(_run_scenario(), daemon.ipc_bus._loop).result(timeout=45.0)
                self.assertIn("MOCKED_BY_HAGIBIS", report["mock_status"])
                self.assertGreater(report["semantic_node_count"], 0)
                self.assertGreater(report["failure_screenshot_len"], 100)
                self.assertGreater(report["failure_console_count"], 0)
                self.assertTrue(report["recovered"])
                self.assertEqual(report["summary"]["project"], "Hagibis-Phoenix")
                self.assertTrue(report["summary"]["confirmed"])
                self.assertGreaterEqual(len(failure_events), 1)
            finally:
                daemon.stop()

    def test_16_firefox_extension_ui_packaging_and_popup_wiring(self) -> None:
        import zipfile

        ext_dir = _REPO_ROOT / "bridge" / "extension"
        val = validate_extension_dir(ext_dir)
        self.assertTrue(val["ok"])
        self.assertEqual(val["extension_id"], EXTENSION_ID)
        self.assertIn("contextMenus", val["permissions"])
        self.assertNotIn("debugger", val["permissions"])

        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        for key in ("icons", "action", "sidebar_action", "options_ui", "commands"):
            self.assertIn(key, manifest)

        # Strict MV3 CSP: zero inline event handlers in HTML UI files
        for html_name in ("popup.html", "sidebar.html", "options.html"):
            html = (ext_dir / html_name).read_text(encoding="utf-8").lower()
            self.assertNotIn("onclick=", html, f"Inline onclick forbidden by MV3 CSP in {html_name}")
            self.assertNotIn("onchange=", html, f"Inline onchange forbidden by MV3 CSP in {html_name}")

        # Build deterministic .xpi archive and inspect entries
        with tempfile.TemporaryDirectory(prefix="hgb-xpi-test-") as td:
            xpi_path = Path(td) / "hagibis-test.xpi"
            pkg = build_xpi(ext_dir, output_path=xpi_path, install_copy=False)
            self.assertTrue(pkg["ok"])
            self.assertTrue(xpi_path.is_file())
            self.assertGreater(pkg["size_bytes"], 5000)
            with zipfile.ZipFile(xpi_path, "r") as zf:
                names = set(zf.namelist())
                for req in (
                    "manifest.json",
                    "background.js",
                    "content_bridge.js",
                    "popup.html",
                    "popup.js",
                    "popup.css",
                    "sidebar.html",
                    "sidebar.js",
                    "options.html",
                    "options.js",
                    "icons/hagibis.svg",
                    "icons/icon-48.png",
                    "icons/icon-128.png",
                ):
                    self.assertIn(req, names, f"Missing {req} in built XPI")

        # Node.js VM harness checking UI message handlers & context menus in background.js
        node_bin = shutil.which("node")
        if node_bin:
            bg_path = ext_dir / "background.js"
            vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
const menuIds = [];
const stored = {};
const posted = [];
const tabsDb = [{ id: 9, windowId: 1, index: 0, active: true, url: 'http://127.0.0.1:4173/', title: 'Hagibis', status: 'complete' }];

const sandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  Date: { now: () => 1700000010000 },
  JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, Function,
  setTimeout: () => 1, clearTimeout: () => {},
  browser: {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: '0.2.0' }),
      connectNative: () => ({
        postMessage: (m) => posted.push(m),
        disconnect: () => {},
        onDisconnect: { addListener: () => {} },
        onMessage: { addListener: () => {} },
      }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    storage: {
      local: {
        get: async (k) => ({ [k]: stored[k] }),
        set: async (obj) => { Object.assign(stored, obj); },
      },
    },
    contextMenus: {
      removeAll: (cb) => cb && cb(),
      create: (opts) => menuIds.push(opts.id),
      onClicked: { addListener: () => {} },
    },
    tabs: {
      query: async () => tabsDb.slice(),
      sendMessage: async (_id, msg) => ({ ok: true, echo: msg.type, nodes: [{ selector: '#ok' }] }),
    },
    cookies: { getAll: async () => [{ name: 'sid', value: '1' }] },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sandbox);

(async () => {
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(menuIds.includes('hagibis-root'));
  assert.ok(menuIds.includes('hagibis-send-selection'));
  assert.ok(menuIds.includes('hagibis-send-semantic'));
  assert.ok(menuIds.includes('hagibis-export-state'));
  assert.ok(menuIds.includes('hagibis-open-sidebar'));

  const st = await onMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.strictEqual(st.ok, true);
  assert.strictEqual(st.version, '0.2.0');
  assert.strictEqual(st.connected, true);

  const sem = await onMsg({ type: 'hagibis_ui_run_action', action: 'semantic_dom', params: { max_nodes: 50 } }, {});
  assert.strictEqual(sem.ok, true);
  assert.strictEqual(sem.result.echo, 'hagibis_get_semantic_dom');

  const tabsRes = await onMsg({ type: 'hagibis_ui_run_action', action: 'tab_list' }, {});
  assert.strictEqual(tabsRes.ok, true);
  assert.strictEqual(tabsRes.tabs.length, 1);

  const mockRes = await onMsg({ type: 'hagibis_ui_run_action', action: 'set_network_mock', params: { mock: { url_pattern: '/api/x', status: 200, body: '{}' } } }, {});
  assert.strictEqual(mockRes.ok, true);

  const saveRes = await onMsg({ type: 'hagibis_ui_save_settings', settings: { ideUrl: 'http://127.0.0.1:4199', hmrEnabled: false } }, {});
  assert.strictEqual(saveRes.ok, true);
  assert.strictEqual(saveRes.settings.ideUrl, 'http://127.0.0.1:4199');
  assert.strictEqual(saveRes.settings.hmrEnabled, false);

  const clr = await onMsg({ type: 'hagibis_ui_clear_events' }, {});
  assert.strictEqual(clr.ok, true);
  console.log('EXT_UI_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            res = subprocess.run([node_bin, "-e", vm_script, str(bg_path)], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("EXT_UI_VM_OK", res.stdout)

    def test_17_firefox_extension_v030_full_feature_suite(self) -> None:
        import zipfile

        ext_dir = _REPO_ROOT / "bridge" / "extension"
        val = validate_extension_dir(ext_dir)
        self.assertTrue(val["ok"])
        self.assertEqual(val["version"], "0.4.1")
        self.assertEqual(val["js_checked"], 8)
        for req_perm in ("downloads", "bookmarks", "clipboardWrite", "contextMenus", "nativeMessaging"):
            self.assertIn(req_perm, val["permissions"])
        self.assertNotIn("debugger", val["permissions"])

        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("devtools_page"), "devtools.html")
        self.assertEqual((manifest.get("omnibox") or {}).get("keyword"), "hgb")

        # Strict MV3 CSP check across all 5 HTML files
        for html_name in ("popup.html", "sidebar.html", "options.html", "devtools.html", "devtools_panel.html"):
            html = (ext_dir / html_name).read_text(encoding="utf-8").lower()
            for forbidden in ("onclick=", "onchange=", "oninput=", "onsubmit="):
                self.assertNotIn(forbidden, html, f"Forbidden inline {forbidden} in {html_name}")

        # Build deterministic v0.3.0 .xpi and verify all 17 files are bundled
        with tempfile.TemporaryDirectory(prefix="hgb-xpi-v030-") as td:
            xpi_path = Path(td) / "hagibis-v030.xpi"
            pkg = build_xpi(ext_dir, output_path=xpi_path, install_copy=False)
            self.assertTrue(pkg["ok"])
            self.assertEqual(pkg["version"], "0.4.1")
            self.assertGreaterEqual(pkg["file_count"], 18)
            with zipfile.ZipFile(xpi_path, "r") as zf:
                names = set(zf.namelist())
                for req in (
                    "manifest.json",
                    "background.js",
                    "content_bridge.js",
                    "popup.html",
                    "popup.js",
                    "popup.css",
                    "sidebar.html",
                    "sidebar.js",
                    "options.html",
                    "options.js",
                    "devtools.html",
                    "devtools.js",
                    "devtools_panel.html",
                    "devtools_panel.js",
                    "icons/hagibis.svg",
                    "icons/icon-48.png",
                    "icons/icon-128.png",
                ):
                    self.assertIn(req, names, f"Missing {req} in v0.3.0 XPI")

        node_bin = shutil.which("node")
        if node_bin:
            vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const cbCode = fs.readFileSync(process.argv[1], 'utf8');
const bgCode = fs.readFileSync(process.argv[2], 'utf8');

// 1. content_bridge.js v0.3.0 checks (intelligence, picker, macro with password redaction, highlight, storage)
const cbEmitted = [];
let cbOnMsg = null;
const docListeners = {};
const pwEl = {
  nodeType: 1, tagName: 'INPUT', id: 'secret-pw', name: 'pw', value: 'TOP_SECRET_999',
  style: {}, classList: { length: 0 }, parentElement: null,
  getAttribute: (a) => (a === 'type' ? 'password' : null),
  getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 24, right: 100, bottom: 24 }),
  scrollIntoView: () => {},
  outerHTML: '<input id="secret-pw" type="password" value="TOP_SECRET_999">',
};
const h1El = { tagName: 'H1', innerText: 'Dashboard', getAttribute: () => null, id: 'title' };
const h3El = { tagName: 'H3', innerText: 'Skipped Level', getAttribute: () => null, id: 'title' };
const imgNoAlt = { tagName: 'IMG', getAttribute: () => null };
const td1 = { innerText: 'Service' }; const td2 = { innerText: 'State' };
const td3 = { innerText: 'hgbd' }; const td4 = { innerText: 'active' };
const tr1 = { querySelectorAll: () => [td1, td2] };
const tr2 = { querySelectorAll: () => [td3, td4] };
const tbl = { querySelectorAll: () => [tr1, tr2] };
const linkExt = { tagName: 'A', innerText: 'Docs', getAttribute: () => 'https://example.com/docs', href: 'https://example.com/docs' };
const btn = {
  nodeType: 1, tagName: 'BUTTON', id: 'save-btn', innerText: 'Save',
  style: {}, classList: { length: 0 }, parentElement: null,
  getAttribute: () => null,
  getBoundingClientRect: () => ({ left: 10, top: 10, width: 80, height: 30, right: 90, bottom: 40 }),
  scrollIntoView: () => {},
  dispatchEvent: () => true,
  outerHTML: '<button id="save-btn">Save</button>',
};
const doc = {
  title: 'Hagibis Dash',
  documentElement: { getAttribute: () => 'en', appendChild: () => {} },
  body: { appendChild: () => {} },
  head: { appendChild: () => {} },
  activeElement: null,
  addEventListener: (ev, fn) => { docListeners[ev] = fn; },
  removeEventListener: (ev) => { delete docListeners[ev]; },
  createElement: () => ({ id: '', style: {}, textContent: '', parentNode: { removeChild: () => {} } }),
  getElementById: (id) => (id === 'save-btn' ? btn : (id === 'secret-pw' ? pwEl : null)),
  querySelector: (sel) => (sel === '#save-btn' ? btn : (sel === '#secret-pw' ? pwEl : null)),
  querySelectorAll: (sel) => {
    if (sel === 'h1, h2, h3, h4, p, li, pre') return [h1El, h3El];
    if (sel === 'table') return [tbl];
    if (sel === 'a[href]') return [linkExt];
    if (sel === 'img') return [imgNoAlt];
    if (sel === 'button, input, select, textarea') return [pwEl, btn];
    if (sel === '[id]') return [h1El, h3El];
    if (sel === 'h1, h2, h3, h4, h5, h6') return [h1El, h3El];
    return [];
  },
};
const ls = new Map([['a', '1']]);
const cbSandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  CSS: { escape: (s) => s },
  Date: { now: () => 1700000020000 },
  Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto' }),
  MouseEvent: class { constructor(t) { this.type = t; } },
  PointerEvent: class { constructor(t) { this.type = t; } },
  KeyboardEvent: class { constructor(t) { this.type = t; } },
  InputEvent: class { constructor(t) { this.type = t; } },
  Event: class { constructor(t) { this.type = t; } },
  MutationObserver: class { observe() {} },
  document: doc,
  location: { href: 'http://127.0.0.1:4173/', origin: 'http://127.0.0.1:4173', reload: () => {} },
  addEventListener: () => {},
  localStorage: { get length() { return ls.size; }, key: (i) => Array.from(ls.keys())[i], getItem: (k) => ls.get(k), setItem: (k, v) => ls.set(k, v), clear: () => ls.clear() },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {}, clear: () => {} },
  browser: {
    runtime: {
      sendMessage: (m) => { if (m && m.hagibis_event) cbEmitted.push(m); },
      onMessage: { addListener: (fn) => { cbOnMsg = fn; } },
    },
  },
};
cbSandbox.window = cbSandbox; cbSandbox.globalThis = cbSandbox; cbSandbox.self = cbSandbox;
vm.runInNewContext(cbCode, cbSandbox);

// 2. background.js v0.3.0 checks (screenshot, storage_inspect, bookmarks, downloads, loopback guard, omnibox)
let bgOnMsg = null;
let omniboxEntered = null;
const posted = [];
const menuIds = [];
const stored = {};
const bgSandbox = {
  console: { error: () => {}, warn: () => {}, log: () => {} },
  Date: { now: () => 1700000020000 },
  JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, Function,
  setTimeout: () => 1, clearTimeout: () => {},
  fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
  browser: {
    runtime: {
      lastError: null,
      getManifest: () => ({ version: '0.3.0' }),
      connectNative: () => ({
        postMessage: (m) => posted.push(m),
        disconnect: () => {},
        onDisconnect: { addListener: () => {} },
        onMessage: { addListener: () => {} },
      }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    storage: { local: { get: async (k) => ({ [k]: stored[k] }), set: async (o) => Object.assign(stored, o) } },
    contextMenus: { removeAll: (cb) => cb && cb(), create: (o) => menuIds.push(o.id), onClicked: { addListener: () => {} } },
    downloads: { onChanged: { addListener: () => {} }, search: async () => [{ id: 1, filename: 'report.pdf', state: 'complete' }] },
    bookmarks: { search: async () => [], create: async (o) => ({ id: 'bm-1', ...o }) },
    omnibox: { onInputChanged: { addListener: () => {} }, onInputEntered: { addListener: (fn) => { omniboxEntered = fn; } } },
    tabs: {
      query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1:4173/', title: 'Dash', status: 'complete' }],
      captureVisibleTab: async () => 'data:image/png;base64,iVBORw0KGgo=',
      sendMessage: async (_id, m) => ({ ok: true, echo: m.type }),
    },
    cookies: { getAll: async () => [{ name: 'sid', value: 'SUPER_COOKIE', domain: '127.0.0.1', path: '/', secure: false, httpOnly: true }], remove: async () => {} },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSandbox);

(async () => {
  // Content intelligence & security
  let intel = null;
  cbOnMsg({ type: 'hagibis_extract_intelligence' }, {}, (r) => { intel = r; });
  assert.ok(intel.markdown.includes('# Dashboard'));
  assert.strictEqual(intel.tables.length, 1);
  assert.strictEqual(intel.tables[0].headers[0], 'Service');
  assert.strictEqual(intel.tables[0].rows[0][1], 'active');
  assert.strictEqual(intel.links.external, 1);
  assert.ok(intel.a11y.missing_alt >= 1);
  assert.ok(intel.a11y.duplicate_ids >= 1);
  assert.ok(intel.a11y.heading_skips >= 1);

  // Macro recorder redacts password fields
  cbOnMsg({ type: 'hagibis_macro_start' }, {}, () => {});
  docListeners.click({ target: btn });
  docListeners.input({ target: pwEl });
  let macroOut = null;
  cbOnMsg({ type: 'hagibis_macro_stop' }, {}, (r) => { macroOut = r; });
  assert.strictEqual(macroOut.steps.length, 2);
  assert.strictEqual(JSON.stringify(macroOut).includes('TOP_SECRET_999'), false);
  assert.strictEqual(macroOut.steps[1].redacted, true);

  let replayOut = null;
  cbOnMsg({ type: 'hagibis_macro_replay', steps: macroOut.steps }, {}, (r) => { replayOut = r; });
  assert.strictEqual(replayOut.replayed, 1);
  assert.strictEqual(replayOut.skipped, 1);

  // Element picker picks element & emits element_picked
  cbOnMsg({ type: 'hagibis_start_picker' }, {}, () => {});
  docListeners.click({ target: pwEl, preventDefault: () => {}, stopPropagation: () => {} });
  const picked = cbEmitted.find((e) => e.hagibis_event === 'element_picked');
  assert.ok(picked);
  assert.strictEqual(JSON.stringify(picked).includes('TOP_SECRET_999'), false);

  // Storage clear
  cbOnMsg({ type: 'hagibis_clear_site_storage' }, {}, () => {});
  assert.strictEqual(ls.size, 0);

  // Background v0.3.1 checks
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(menuIds.includes('hagibis-pick-element'));
  assert.ok(menuIds.includes('hagibis-capture-shot'));

  const shot = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'capture_screenshot' }, {});
  assert.strictEqual(shot.ok, true);
  assert.ok(shot.data_url.startsWith('data:image/png;base64,'));

  const insp = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'storage_inspect', params: { reveal: false } }, {});
  assert.strictEqual(insp.ok, true);
  assert.strictEqual(insp.cookies[0].value, '[MASKED]');
  assert.strictEqual(JSON.stringify(insp).includes('SUPER_COOKIE'), false);

  const bm = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'bookmark_save' }, {});
  assert.strictEqual(bm.ok, true);

  const dl = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'download_list' }, {});
  assert.strictEqual(dl.downloads.length, 1);

  // Loopback-only guard rejects external IDE URLs
  await bgOnMsg({ type: 'hagibis_ui_save_settings', settings: { ideUrl: 'https://evil.example', ideToken: 'tok-123' } }, {});
  const blocked = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ide_status' }, {});
  assert.strictEqual(blocked.ok, false);
  assert.ok(String(blocked.error).includes('ide_url_must_be_loopback'));

  // Omnibox hgb ask dispatches ai_prompt
  assert.ok(typeof omniboxEntered === 'function');
  omniboxEntered('ask summarize this page');
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(posted.some((m) => m.type === 'ai_prompt' && m.prompt === 'summarize this page'));

  console.log('EXT_V030_VM_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            res = subprocess.run(
                [node_bin, "-e", vm_script, str(ext_dir / "content_bridge.js"), str(ext_dir / "background.js")],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("EXT_V030_VM_OK", res.stdout)

    def test_18_pass6_fixes(self) -> None:
        import io
        import struct
        from bridge.daemon import BridgeDaemonConfig, HagibisFirefoxDaemon
        from bridge.hmr_watcher import HmrWatcherConfig
        from bridge.native_messaging_host import MAX_INBOUND_NATIVE_BYTES, read_native_message
        from bridge.self_healing_loop import ChronoWarpSnapshotStore

        ext_dir = _REPO_ROOT / "bridge" / "extension"
        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], "0.4.1")
        main_cs = [cs for cs in manifest["content_scripts"] if cs.get("world") == "MAIN"]
        self.assertEqual(len(main_cs), 1)
        self.assertIn("page_hook.js", main_cs[0]["js"])
        self.assertTrue((ext_dir / "page_hook.js").is_file())

        # HMR watcher safe default poll interval >= 500ms
        cfg = HmrWatcherConfig(root_dir=_REPO_ROOT)
        self.assertGreaterEqual(cfg.poll_interval_ms, 500)
        self.assertGreaterEqual(cfg.content_hash_sweep_interval_s, 10.0)

        # Native messaging stdin accepts >1 MiB inbound payloads (e.g. tab screenshots)
        self.assertGreater(MAX_INBOUND_NATIVE_BYTES, 1024 * 1024)
        big_body = json.dumps({"type": "tab_screenshot", "data": "x" * (1200 * 1024)}).encode("utf-8")
        stream = io.BytesIO(struct.pack("<I", len(big_body)) + big_body)
        parsed = read_native_message(stream)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["type"], "tab_screenshot")

        # Daemon _on_browser_error_event unwraps nested payload.data properly
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=td_path,
                    ws_port=0,
                    unix_socket_path=td_path / "p6.sock",
                    auto_heal=False,
                    session_store_dir=td_path / "sess",
                )
            )
            daemon._on_browser_error_event(
                {
                    "payload": {
                        "type": "runtime_error",
                        "url": "http://127.0.0.1:4173/",
                        "data": {
                            "message": "ReferenceError: foo is not defined",
                            "source_url": "http://127.0.0.1:4173/app.js",
                            "line": 12,
                            "col": 4,
                        },
                    }
                }
            )
            self.assertEqual(len(daemon._recent_errors), 1)
            _, err = daemon._recent_errors[0]
            self.assertEqual(err.source_url, "http://127.0.0.1:4173/app.js")
            self.assertEqual(err.line, 12)
            self.assertEqual(err.col, 4)

            # ChronoWarpSnapshotStore enforces retention cap
            store = ChronoWarpSnapshotStore(td_path / "cw", max_snapshots=5)
            target = td_path / "sample.txt"
            for i in range(8):
                target.write_text(f"v{i}", encoding="utf-8")
                store.capture(target)
            self.assertLessEqual(len(list((td_path / "cw").glob("cw-*.bak"))), 5)

        bg_src = (ext_dir / "background.js").read_text(encoding="utf-8")
        for needle in ("synthesizeCookieUrl", "isStreamAllowedBySettings", "ide_models", "ide_select_model", "pipeline_step", "executeUserScriptSafe"):
            self.assertIn(needle, bg_src)

    def test_19_v040_internal_process_and_browser_control(self) -> None:
        from bridge.daemon import BridgeDaemonConfig, HagibisFirefoxDaemon
        from bridge.firefox_process_controller import (
            classify_firefox_role,
            inspect_memory_pressure,
            is_safe_child_content_role,
            list_firefox_processes,
            set_process_nice,
            terminate_content_process,
        )
        from bridge.ipc_bus import LocalIpcBus

        # 1. Process role classification & strict safety invariants
        self.assertEqual(classify_firefox_role("firefox", "/snap/firefox/current/usr/lib/firefox/firefox"), "main")
        self.assertEqual(classify_firefox_role("Isolated Web Co", "/usr/lib/firefox/firefox -contentproc 4 tab"), "isolated_web_content")
        self.assertEqual(classify_firefox_role("Web Content", "/usr/lib/firefox/firefox -contentproc 2 tab"), "web_content")
        self.assertEqual(classify_firefox_role("Socket Process", "/usr/lib/firefox/firefox -contentproc 1 socket"), "socket")
        self.assertEqual(classify_firefox_role("RDD Process", "/usr/lib/firefox/firefox -contentproc 3 rdd"), "rdd")
        self.assertEqual(classify_firefox_role("WebExtensions", "/usr/lib/firefox/firefox -contentproc 5 tab"), "webextensions")
        self.assertIsNone(classify_firefox_role("python3", "python3 -m bridge.daemon"))

        self.assertTrue(is_safe_child_content_role("web_content"))
        self.assertTrue(is_safe_child_content_role("isolated_web_content"))
        self.assertFalse(is_safe_child_content_role("main"))
        self.assertFalse(is_safe_child_content_role("socket"))
        self.assertFalse(is_safe_child_content_role("webextensions"))

        # Real Linux /proc inspection succeeds and refuses unsafe kills/renices
        snap = list_firefox_processes()
        self.assertTrue(snap["ok"])
        self.assertGreater(snap["host_mem_available_mb"], 0)
        pressure = inspect_memory_pressure()
        self.assertTrue(pressure["ok"])
        self.assertIn(pressure["recommendation"], ("ok", "discard_idle_tabs", "throttle_and_discard"))

        self.assertFalse(terminate_content_process(1)["ok"])
        self.assertFalse(terminate_content_process(os.getpid())["ok"])
        self.assertFalse(set_process_nice(os.getpid(), 15)["ok"])

        # 2. Manifest v0.4.0 permissions check (no Chrome-only "debugger")
        ext_dir = _REPO_ROOT / "bridge" / "extension"
        manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], "0.4.1")
        perms = set(manifest["permissions"])
        for req_perm in (
            "webRequestBlocking",
            "contextualIdentities",
            "browsingData",
            "history",
            "sessions",
            "management",
            "privacy",
            "proxy",
            "dns",
        ):
            self.assertIn(req_perm, perms)
        self.assertNotIn("debugger", perms)

        # 3. Daemon handles firefox.cmd.firefox_proc_list IPC request directly
        with tempfile.TemporaryDirectory() as td:
            sock = Path(td) / "proc.sock"
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=Path(td),
                    ws_port=0,
                    unix_socket_path=sock,
                    auto_heal=False,
                    session_store_dir=Path(td) / "sess",
                ),
                ipc_bus=LocalIpcBus(ws_port=0, unix_socket_path=sock),
            )
            replies: List[Dict[str, Any]] = []
            daemon.ipc_bus.subscribe("firefox.ext.proc_result", lambda env: replies.append(env.get("payload", env)))
            daemon.start()
            try:
                daemon.ipc_bus.publish_threadsafe(
                    "firefox.cmd.firefox_proc_list",
                    {"request_id": "t19-proc-1"},
                    source="test",
                )
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not replies:
                    time.sleep(0.05)
                self.assertEqual(len(replies), 1)
                self.assertEqual(replies[0]["request_id"], "t19-proc-1")
                self.assertTrue(replies[0]["result"]["ok"])
            finally:
                daemon.stop()

        # 4. Node VM test for all v0.4.0 background.js internal-process & browser-kernel APIs
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary not available on PATH")
        vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');

const posted = [];
let onMsg = null;
let onPortMsg = null;
let onBeforeReqBlock = null;
let onHeadersRecv = null;
let onProxyReq = null;
const containers = [];
const discarded = [];
const insertedCss = [];
const proxyHits = [];
const tabsDb = [
  { id: 1, active: true, audible: false, pinned: false, discarded: false, url: 'https://example.com', title: 'Active' },
  { id: 2, active: false, audible: false, pinned: false, discarded: false, url: 'https://bg.example', title: 'IdleBg' },
  { id: 3, active: false, audible: true, pinned: false, discarded: false, url: 'https://audio.example', title: 'Music' },
];
const port = {
  postMessage: (m) => {
    posted.push(m);
    if (m.type === 'host_proc_list' && onPortMsg) {
      setTimeout(() => onPortMsg({
        type: 'host_rpc_result',
        request_id: m.request_id,
        rpc: 'host_proc_list',
        result: { ok: true, count: 2, total_pss_mb: 240.5, host_mem_available_mb: 4800, processes: [{ pid: 9999, role: 'web_content', pss_mb: 120, threads: 8, nice: 0, safe_to_terminate: true }] },
      }), 5);
    }
  },
  disconnect: () => {},
  onMessage: { addListener: (fn) => { onPortMsg = fn; } },
  onDisconnect: { addListener: () => {} },
};

const sandbox = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL,
  setTimeout, clearTimeout,
  TextDecoder, TextEncoder, Uint8Array,
  fetch: async (url) => {
    if (String(url).includes(':11434/api/tags')) {
      return { ok: true, status: 200, json: async () => ({ models: [{ name: 'qwen2.5-coder:1.5b', size: 986062089 }] }) };
    }
    return { ok: true, status: 200, json: async () => ({}) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.0' }),
      connectNative: () => port,
      onMessage: { addListener: (fn) => { onMsg = fn; } },
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
    },
    tabs: {
      query: async () => tabsDb.slice(),
      get: async (id) => tabsDb.find((t) => t.id === id) || tabsDb[0],
      create: async (opts) => { const t = { id: 9, active: Boolean(opts.active), url: opts.url, cookieStoreId: opts.cookieStoreId }; tabsDb.push(t); return t; },
      update: async (id, patch) => Object.assign(tabsDb.find((t) => t.id === id) || {}, patch),
      duplicate: async (id) => ({ id: 10, url: 'https://dup.example', active: false }),
      reload: async () => {},
      setZoom: async () => {},
      move: async () => ({}),
      discard: async (ids) => { (Array.isArray(ids) ? ids : [ids]).forEach((i) => discarded.push(i)); },
      saveAsPDF: async () => 'saved',
      sendMessage: async () => ({ ok: true }),
    },
    cookies: { getAll: async () => [], set: async () => {} },
    storage: { local: { get: async () => ({}), set: async () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
    contextMenus: { removeAll: async () => {}, create: () => {}, onClicked: { addListener: () => {} } },
    omnibox: { onInputEntered: { addListener: () => {} } },
    webNavigation: { onCommitted: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    webRequest: {
      onBeforeRequest: { addListener: (fn, _f, extra) => { if (extra && extra.includes('blocking')) onBeforeReqBlock = fn; } },
      onBeforeSendHeaders: { addListener: () => {} },
      onHeadersReceived: { addListener: (fn) => { onHeadersRecv = fn; } },
      onCompleted: { addListener: () => {} },
      onErrorOccurred: { addListener: () => {} },
    },
    contextualIdentities: {
      query: async () => containers.slice(),
      create: async (spec) => { const c = { ...spec, cookieStoreId: `firefox-container-${containers.length + 1}` }; containers.push(c); return c; },
      remove: async (id) => ({ cookieStoreId: id }),
    },
    browsingData: { remove: async () => {} },
    history: { search: async () => [{ url: 'https://example.com', title: 'Ex' }], deleteUrl: async () => {} },
    sessions: { getRecentlyClosed: async () => [{ tab: { sessionId: 's1', url: 'https://old.example' } }], restore: async (sid) => ({ sessionId: sid || 's1' }) },
    management: { getAll: async () => [{ id: 'hagibis-bridge@local.hagibis', name: 'Hagibis', version: '0.4.0', enabled: true, type: 'extension', mayDisable: true }], setEnabled: async () => {} },
    privacy: { network: { networkPredictionEnabled: { get: async () => ({ value: false }), set: async () => true } } },
    proxy: { onRequest: { addListener: (fn) => { onProxyReq = fn; } } },
    dns: { resolve: async (h) => ({ canonicalName: h, addresses: ['127.0.0.1'] }) },
    scripting: {
      executeScript: async () => [],
      registerContentScripts: async () => {},
      getRegisteredContentScripts: async () => [{ id: 'dyn-1' }],
      unregisterContentScripts: async () => {},
      insertCSS: async (o) => { insertedCss.push(o.css); },
      removeCSS: async () => {},
    },
    downloads: { download: async () => 77, pause: async () => {}, resume: async () => {}, cancel: async () => {}, search: async () => [] },
  },
};
vm.runInNewContext(bgCode, sandbox);

(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});

  // Native host /proc RPC
  const procs = await run('firefox_proc_list');
  assert.strictEqual(procs.ok, true);
  assert.strictEqual(procs.count, 2);

  // Default Model Switcher points to Ollama :11434
  const st0 = await onMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.strictEqual(st0.settings.modelUrl, 'http://127.0.0.1:11434');
  const mods = await run('ide_models');
  assert.strictEqual(mods.ok, true);
  assert.strictEqual(mods.source, 'ollama');
  assert.strictEqual(mods.data.models[0].id, 'qwen2.5-coder:1.5b');
  const sel = await run('ide_select_model', { model: 'phi3:3.8b', provider: 'ollama' });
  assert.strictEqual(sel.ok, true);
  assert.strictEqual(sel.data.active_model, 'phi3:3.8b');

  // Necko blocking & response header rewrite
  const nr = await run('net_rule_add', { url_pattern: 'ads.example', block: true, resp_headers: { 'X-Hgb': '1' } });
  assert.strictEqual(nr.ok, true);
  assert.strictEqual(JSON.stringify(onBeforeReqBlock({ url: 'https://ads.example/banner.js', tabId: 1 })), '{"cancel":true}');
  const hdrRes = onHeadersRecv({ url: 'https://ads.example/ok', responseHeaders: [] });
  assert.strictEqual(hdrRes.responseHeaders[0].name, 'X-Hgb');
  await run('net_rule_clear');

  // Containers
  const cc = await run('container_create', { name: 'HagibisLab' });
  assert.strictEqual(cc.ok, true);
  const ct = await run('container_open_tab', { cookie_store_id: cc.container.cookieStoreId, url: 'https://lab.example' });
  assert.strictEqual(ct.ok, true);
  assert.strictEqual((await run('container_list')).containers.length, 1);

  // Tab discard skips active & audible
  const disc = await run('tab_discard', { all_background: true });
  assert.strictEqual(JSON.stringify(disc.discarded_ids), '[2]');
  assert.strictEqual(JSON.stringify(discarded), '[2]');

  // Browsing data, history, sessions, addons (self-disable refused)
  assert.strictEqual((await run('browsing_data_clear')).ok, true);
  assert.strictEqual((await run('history_search', { query: 'ex' })).count, 1);
  assert.strictEqual((await run('sessions_recent')).count, 1);
  assert.strictEqual((await run('sessions_restore')).ok, true);
  assert.strictEqual((await run('addon_list')).count, 1);
  assert.strictEqual((await run('addon_set_enabled', { id: 'hagibis-bridge@local.hagibis', enabled: false })).error, 'refused_self_disable');

  // Privacy, Proxy, DNS, CSS, Downloads (file:// rejected)
  assert.strictEqual((await run('privacy_get')).settings['network.networkPredictionEnabled'].value, false);
  await run('proxy_rule_add', { host_pattern: 'internal.local', type: 'http', host: '127.0.0.1', port: 8888 });
  assert.strictEqual(JSON.stringify(onProxyReq({ url: 'http://app.internal.local/x' })), '{"type":"http","host":"127.0.0.1","port":8888}');
  assert.strictEqual(JSON.stringify((await run('dns_resolve', { hostname: 'localhost' })).record.addresses), '["127.0.0.1"]');
  assert.strictEqual((await run('css_insert', { css: 'body{margin:0}' })).ok, true);
  assert.strictEqual(insertedCss.length, 1);
  assert.strictEqual((await run('download_start', { url: 'file:///etc/passwd' })).ok, false);
  assert.strictEqual((await run('download_start', { url: 'https://example.com/a.txt' })).download_id, 77);
  assert.strictEqual((await run('download_control', { download_id: 77, op: 'cancel' })).ok, true);

  console.log('EXT_V040_INTERNAL_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = subprocess.run([node_bin, "-e", vm_script, str(ext_dir / "background.js")], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, msg=f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        self.assertIn("EXT_V040_INTERNAL_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
