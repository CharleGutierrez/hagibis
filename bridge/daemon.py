#!/usr/bin/env python3
"""Top-Level Hagibis-Firefox Symbiosis Daemon & CLI Orchestrator.

Usage:
  python3 -m bridge.daemon --mode [bridge|headless|headful] --watch /media/toshiba/Lexar/hagibis
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from bridge.bidi_marionette_client import (
    BiDiTelemetryRelay,
    FirefoxSessionSupervisor,
    FirefoxSupervisorConfig,
    MarionetteClient,
    WebDriverBiDiClient,
    WebDriverBiDiError,
    _decode_bidi_remote_value,
)
from bridge.firefox_process_controller import (
    inspect_memory_pressure,
    list_firefox_processes,
    set_process_nice,
    terminate_content_process,
)
from bridge.hmr_watcher import HmrEvent, HmrFileWatcher, HmrWatcherConfig
from bridge.ipc_bus import LocalIpcBus
from bridge.self_healing_loop import (
    BrowserErrorPayload,
    BrowserHealthReport,
    ChronoWarpSnapshotStore,
    DeterministicAstPatcher,
    GovernanceGateAdapter,
    OtelHealingEmitter,
    SelfHealingOrchestrator,
)
from bridge.session_cloner import (
    SessionSnapshot,
    SessionStateCloner,
    build_storage_export_js,
    build_storage_import_js,
)

LOGGER = logging.getLogger("hagibis.bridge.daemon")


@dataclass
class BridgeDaemonConfig:
    mode: str = "bridge"  # "bridge" | "headless" | "headful"
    workspace_root: Path = Path("/media/toshiba/Lexar/hagibis")
    watch_subdirs: tuple[str, ...] = ()
    ws_host: str = "127.0.0.1"
    ws_port: int = 8765
    unix_socket_path: Optional[Path] = None
    marionette_port: int = 2828
    remote_debugging_port: int = 9222
    debugger_server_port: int = 0
    otel_jsonl_sink: Optional[Path] = None
    session_store_dir: Optional[Path] = None
    max_firefox_rss_mb: int = 1200
    auto_heal: bool = True
    profile_dir: Optional[Path] = None
    health_check_wait_s: float = 0.05
    auto_install_extension: bool = False


class HagibisFirefoxDaemon:
    """Unified supervisor for Firefox IPC, HMR live reload, self-healing, and session cloning."""

    def __init__(
        self,
        config: BridgeDaemonConfig,
        *,
        ipc_bus: Optional[LocalIpcBus] = None,
        supervisor: Optional[FirefoxSessionSupervisor] = None,
        render_and_check: Optional[Callable[[Optional[str]], BrowserHealthReport]] = None,
    ) -> None:
        self.config = config
        self._stop_event = threading.Event()
        self._started = False

        self.ipc_bus = ipc_bus or LocalIpcBus(
            ws_host=config.ws_host,
            ws_port=config.ws_port,
            unix_socket_path=config.unix_socket_path,
        )
        self.supervisor = supervisor
        if self.supervisor is None and config.mode in ("headless", "headful"):
            self.supervisor = FirefoxSessionSupervisor(
                FirefoxSupervisorConfig(
                    profile_dir=config.profile_dir,
                    headless=(config.mode == "headless"),
                    marionette_port=config.marionette_port,
                    remote_debugging_port=config.remote_debugging_port,
                    debugger_server_port=config.debugger_server_port,
                    max_rss_mb=config.max_firefox_rss_mb,
                )
            )
        self.bidi_client: Optional[WebDriverBiDiClient] = None
        self._bidi_relay: Optional[BiDiTelemetryRelay] = None
        self._last_healing_state: str = "IDLE"
        self._recent_errors: deque[Tuple[float, BrowserErrorPayload]] = deque(maxlen=64)
        self._errors_lock = threading.Lock()
        self._recent_ai_prompts: deque[Dict[str, Any]] = deque(maxlen=32)
        self._ai_prompts_lock = threading.Lock()
        self._context_inbox: deque[Dict[str, Any]] = deque(maxlen=64)
        self._context_inbox_lock = threading.Lock()
        self._last_ide_telemetry_push = 0.0
        self._ide_telemetry_lock = threading.Lock()
        self._heal_proposals: deque[Dict[str, Any]] = deque(maxlen=16)
        self._heal_proposals_lock = threading.Lock()
        self._healing_in_progress = threading.Event()
        self._heal_threads: list[threading.Thread] = []
        self._heal_threads_lock = threading.Lock()

        self.governance_gate = GovernanceGateAdapter()
        self.otel_emitter = OtelHealingEmitter(jsonl_sink=config.otel_jsonl_sink)
        self.session_cloner = SessionStateCloner(store_dir=config.session_store_dir)
        self.healer = SelfHealingOrchestrator(
            config.workspace_root,
            render_and_check=render_and_check or self._default_render_and_check,
            governance_gate=self.governance_gate,
            snapshot_store=ChronoWarpSnapshotStore(),
            patcher=DeterministicAstPatcher(),
            otel_emitter=self.otel_emitter,
        )
        self.hmr_watcher = HmrFileWatcher(
            HmrWatcherConfig(
                root_dir=config.workspace_root,
                watch_subdirs=config.watch_subdirs,
            ),
            ipc_bus=self.ipc_bus,
            on_event=self._on_hmr_event,
        )

    def _default_render_and_check(self, rel_path: Optional[str]) -> BrowserHealthReport:
        t0 = time.monotonic()
        self.ipc_bus.publish_threadsafe(
            "browser.health_check",
            {"rel_path": rel_path, "ts_ms": int(time.time() * 1000)},
            source="daemon",
        )
        if self.config.health_check_wait_s > 0:
            time.sleep(self.config.health_check_wait_s)
        with self._errors_lock:
            new_errs = [err for ts, err in self._recent_errors if ts >= t0]
        return BrowserHealthReport(healthy=(len(new_errs) == 0), errors=new_errs)

    def _on_hmr_event(self, event: HmrEvent) -> None:
        if self.config.auto_heal and event.change_kind != "deleted":
            self.healer.run_closed_loop(event.rel_path)

    def attach_bidi_client(self, bidi_client: WebDriverBiDiClient) -> BiDiTelemetryRelay:
        """Binds a live WebDriverBiDiClient stream directly onto the daemon IPC bus."""
        self.bidi_client = bidi_client
        relay = BiDiTelemetryRelay(bidi_client, self.ipc_bus)
        self._bidi_relay = relay
        return relay

    def _run_heal_worker(self, err: BrowserErrorPayload) -> None:
        try:
            outcome = self.healer.handle_browser_error(err)
            self._last_healing_state = outcome.final_state
            diff_detail = str(getattr(outcome, "diff", "") or getattr(outcome, "patch", "") or "").strip()
            proposal = {
                "id": outcome.snapshot_id or f"heal-{int(time.time() * 1000)}",
                "status": outcome.status,
                "file": outcome.rel_path or err.source_url,
                "reason": str(outcome.reason or "")[:300],
                "diff_preview": diff_detail[:4000] if diff_detail else f"state={outcome.final_state} status={outcome.status} file={outcome.rel_path or err.source_url}",
                "snapshot_id": outcome.snapshot_id,
                "ts_ms": int(time.time() * 1000),
            }
            with self._heal_proposals_lock:
                self._heal_proposals.append(proposal)
            self.ipc_bus.publish_threadsafe(
                "healing.outcome",
                {
                    "status": outcome.status,
                    "rel_path": outcome.rel_path,
                    "reason": outcome.reason,
                    "final_state": outcome.final_state,
                    "state_trace": outcome.state_trace,
                    "snapshot_id": outcome.snapshot_id,
                },
                source="daemon",
            )
            if outcome.status == "healed" and outcome.rel_path:
                ext = Path(outcome.rel_path).suffix.lower()
                event_type = "css_hot_swap" if ext == ".css" else "js_reload"
                hmr_payload: Dict[str, Any] = {
                    "command": "hmr_apply",
                    "rel_path": outcome.rel_path,
                    "event_type": event_type,
                    "preserve_state": True,
                }
                if event_type == "css_hot_swap":
                    try:
                        css_file = (self.config.workspace_root / outcome.rel_path).resolve()
                        css_file.relative_to(self.config.workspace_root.resolve())
                        raw_css = css_file.read_bytes()
                        if len(raw_css) <= 128 * 1024:
                            hmr_payload["inline_content"] = raw_css.decode("utf-8", errors="replace")
                    except (OSError, ValueError):
                        pass
                self.ipc_bus.publish_threadsafe(
                    "firefox.hmr.apply",
                    hmr_payload,
                    source="daemon",
                )
        except Exception:
            LOGGER.exception("Self-healing worker failed for %s", err.source_url)
        finally:
            self._healing_in_progress.clear()

    def _on_browser_error_event(self, envelope: Dict[str, Any]) -> None:
        raw_payload = envelope.get("payload", envelope)
        if not isinstance(raw_payload, dict):
            raw_payload = {}
        nested = raw_payload.get("data")
        payload = nested if isinstance(nested, dict) else raw_payload
        try:
            line = max(1, int(payload.get("line", raw_payload.get("line", 1)) or 1))
        except (TypeError, ValueError):
            line = 1
        try:
            col = max(1, int(payload.get("col", raw_payload.get("col", 1)) or 1))
        except (TypeError, ValueError):
            col = 1
        err = BrowserErrorPayload(
            message=str(payload.get("message", raw_payload.get("message", "Unknown browser error"))),
            source_url=str(payload.get("source_url", raw_payload.get("source_url", raw_payload.get("url", "")))),
            line=line,
            col=col,
            stack=str(payload.get("stack", raw_payload.get("stack", ""))),
            dom_snapshot=str(payload.get("dom_snapshot", raw_payload.get("dom_snapshot", ""))),
            console_tail=list(payload.get("console_tail", raw_payload.get("console_tail", []))),
            error_type=str(payload.get("error_type", raw_payload.get("error_type", "runtime_error"))),
        )
        with self._errors_lock:
            self._recent_errors.append((time.monotonic(), err))
        self._push_telemetry_to_ide("runtime_error", {
            "message": err.message[:300],
            "source_url": err.source_url[:300],
            "line": err.line,
            "col": err.col,
            "error_type": err.error_type,
        })

        if not self.config.auto_heal:
            return
        with self._heal_threads_lock:
            if self._healing_in_progress.is_set():
                return
            self._healing_in_progress.set()
            self._heal_threads = [t for t in self._heal_threads if t.is_alive()]
            worker = threading.Thread(
                target=self._run_heal_worker,
                args=(err,),
                name="hgb-heal-worker",
                daemon=True,
            )
            self._heal_threads.append(worker)
        worker.start()

    async def _reconnect_bidi_after_restart(self) -> None:
        if self.config.remote_debugging_port <= 0:
            return
        try:
            if self.bidi_client is not None:
                try:
                    await self.bidi_client.close()
                except Exception:
                    pass
                self.bidi_client = None
            client = WebDriverBiDiClient(
                f"ws://127.0.0.1:{self.config.remote_debugging_port}/session",
                timeout=20.0,
            )
            await client.connect()
            await client.session_new({"alwaysMatch": {"webSocketUrl": True}})
            self.attach_bidi_client(client)
            await client.subscribe()
            try:
                await client.install_page_telemetry_preload()
            except WebDriverBiDiError as exc:
                LOGGER.warning("Preload telemetry script rejected after restart: %s", exc)
        except Exception as exc:
            LOGGER.warning("Failed reconnecting BiDi client after Firefox restart: %s", exc)

    async def _start_live_firefox(self) -> None:
        assert self.supervisor is not None
        self.supervisor.on_restart = self._reconnect_bidi_after_restart
        await self.supervisor.start()
        self.supervisor.start_watchdog()
        if self.config.auto_install_extension:
            ext_dir = Path(__file__).resolve().parent / "extension"
            m3 = MarionetteClient("127.0.0.1", self.config.marionette_port, timeout=15.0)
            session_open = False
            try:
                await m3.connect()
                await m3.new_session()
                session_open = True
                await m3.install_temporary_addon(ext_dir)
            finally:
                if session_open:
                    try:
                        await m3.delete_session()
                    except Exception:
                        pass
                await m3.close()
        if self.config.remote_debugging_port > 0:
            client = WebDriverBiDiClient(
                f"ws://127.0.0.1:{self.config.remote_debugging_port}/session",
                timeout=20.0,
            )
            await client.connect()
            await client.session_new({"alwaysMatch": {"webSocketUrl": True}})
            self.attach_bidi_client(client)
            await client.subscribe()
            try:
                await client.install_page_telemetry_preload()
            except WebDriverBiDiError as exc:
                LOGGER.warning("Preload telemetry script rejected by Firefox BiDi: %s", exc)

    async def _stop_live_firefox(self) -> None:
        if self.bidi_client is not None:
            client = self.bidi_client
            self.bidi_client = None
            try:
                if client.session_id:
                    await client.session_end()
            except Exception:
                pass
            try:
                await client.close()
            except Exception:
                pass
        if self.supervisor is not None:
            try:
                await self.supervisor.shutdown()
            except Exception:
                pass

    async def _resolve_active_context_coro(self, context: Optional[str]) -> str:
        if self.bidi_client is None:
            raise RuntimeError("No active WebDriver BiDi client attached to daemon")
        if context:
            return context
        tree = await self.bidi_client.get_tree()
        if not tree or not tree[0].get("context"):
            raise RuntimeError("No active Firefox browsing context available")
        return str(tree[0]["context"])

    async def _export_live_session_coro(
        self,
        snapshot_name: str,
        allowed_domains: Sequence[str],
        context: Optional[str],
    ) -> Path:
        assert self.bidi_client is not None
        ctx = await self._resolve_active_context_coro(context)
        raw_cookies = await self.bidi_client.get_cookies()
        norm_cookies: list[Dict[str, Any]] = []
        for c in raw_cookies:
            if not isinstance(c, dict):
                continue
            item = dict(c)
            val = item.get("value")
            if isinstance(val, dict):
                item["value"] = _decode_bidi_remote_value(val)
            norm_cookies.append(item)

        export_js = build_storage_export_js()
        fn = f"async () => JSON.stringify(await (async () => {{ {export_js} }})())"
        res = await self.bidi_client.call_function(ctx, fn, await_promise=True)
        raw_val = (res.get("result") or {})
        if isinstance(raw_val, dict) and raw_val.get("type") == "string":
            storage_data = json.loads(str(raw_val.get("value") or "{}"))
        else:
            decoded = _decode_bidi_remote_value(raw_val)
            storage_data = decoded if isinstance(decoded, dict) else {}

        origin = str(storage_data.get("origin") or "")
        ls_map: Dict[str, Dict[str, str]] = {}
        ss_map: Dict[str, Dict[str, str]] = {}
        idb_map: Dict[str, Dict[str, Dict[str, list[Any]]]] = {}
        if origin and origin != "null":
            if isinstance(storage_data.get("localStorage"), dict):
                ls_map[origin] = {str(k): str(v) for k, v in storage_data["localStorage"].items()}
            if isinstance(storage_data.get("sessionStorage"), dict):
                ss_map[origin] = {str(k): str(v) for k, v in storage_data["sessionStorage"].items()}
            if isinstance(storage_data.get("indexedDB"), dict):
                idb_map[origin] = storage_data["indexedDB"]

        snap = SessionSnapshot(
            snapshot_name=snapshot_name,
            source_profile=str(self.config.profile_dir or "live_bidi"),
            allowed_domains=list(allowed_domains),
            cookies=norm_cookies,
            local_storage=ls_map,
            session_storage=ss_map,
            indexed_db=idb_map,
        )
        return self.session_cloner.save_snapshot(snap)

    def export_live_session(
        self,
        snapshot_name: str,
        allowed_domains: Sequence[str],
        *,
        context: Optional[str] = None,
    ) -> Path:
        loop = self.ipc_bus._loop
        if loop is None or not loop.is_running() or self.bidi_client is None:
            raise RuntimeError("Live BiDi session and IPC loop must be active to export session")
        return asyncio.run_coroutine_threadsafe(
            self._export_live_session_coro(snapshot_name, allowed_domains, context),
            loop,
        ).result(timeout=20.0)

    async def _import_live_session_coro(
        self,
        snapshot: SessionSnapshot,
        context: Optional[str],
    ) -> Dict[str, Any]:
        assert self.bidi_client is not None
        ctx = await self._resolve_active_context_coro(context)
        cookies_restored = 0
        for c in snapshot.cookies:
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            domain = c.get("domain")
            if not name or not domain:
                continue
            raw_val = c.get("value", "")
            value = _decode_bidi_remote_value(raw_val) if isinstance(raw_val, dict) else raw_val
            same_site_raw = str(c.get("same_site", c.get("sameSite", "lax")) or "lax").lower()
            if same_site_raw not in ("lax", "strict", "none"):
                same_site_raw = "lax"
            await self.bidi_client.set_cookie(
                name=str(name),
                value=str(value),
                domain=str(domain),
                path=str(c.get("path", "/") or "/"),
                secure=bool(c.get("secure", False)),
                http_only=bool(c.get("http_only", c.get("httpOnly", False))),
                same_site=same_site_raw,
            )
            cookies_restored += 1

        origin_res = await self.bidi_client.call_function(
            ctx, "() => window.location.origin", await_promise=False
        )
        current_origin = str((origin_res.get("result") or {}).get("value") or "")
        all_origins = set(snapshot.local_storage) | set(snapshot.session_storage) | set(snapshot.indexed_db)
        origins_restored = 0
        for origin in sorted(all_origins):
            if current_origin and origin == current_origin:
                import_js = build_storage_import_js(
                    snapshot.local_storage.get(origin, {}),
                    snapshot.session_storage.get(origin, {}),
                    snapshot.indexed_db.get(origin, {}),
                )
                await self.bidi_client.call_function(
                    ctx, f"async () => {{ {import_js} }}", await_promise=True
                )
                origins_restored += 1
        return {"cookies_restored": cookies_restored, "origins_restored": origins_restored}

    def import_live_session(
        self,
        snapshot_path: Path,
        *,
        context: Optional[str] = None,
    ) -> Dict[str, Any]:
        snapshot = self.session_cloner.load_snapshot(snapshot_path)
        loop = self.ipc_bus._loop
        if loop is None or not loop.is_running() or self.bidi_client is None:
            raise RuntimeError("Live BiDi session and IPC loop must be active to import session")
        return asyncio.run_coroutine_threadsafe(
            self._import_live_session_coro(snapshot, context),
            loop,
        ).result(timeout=20.0)

    def _on_host_proc_cmd(self, envelope: Dict[str, Any]) -> None:
        topic = str(envelope.get("topic", ""))
        payload = envelope.get("payload", {})
        if not isinstance(payload, dict):
            payload = {}
        req_id = payload.get("request_id") or envelope.get("id")
        cmd = topic.split(".")[-1]
        if cmd == "firefox_proc_list":
            result = list_firefox_processes()
        elif cmd == "firefox_proc_nice":
            try:
                result = set_process_nice(int(payload.get("pid", 0)), int(payload.get("nice", 10)))
            except (TypeError, ValueError) as exc:
                result = {"ok": False, "error": f"invalid_args: {exc}"}
        elif cmd == "firefox_proc_terminate":
            try:
                result = terminate_content_process(
                    int(payload.get("pid", 0)),
                    force=bool(payload.get("force", False)),
                )
            except (TypeError, ValueError) as exc:
                result = {"ok": False, "error": f"invalid_args: {exc}"}
        elif cmd == "heal_proposals_list":
            with self._heal_proposals_lock:
                proposals = list(self._heal_proposals)
            snapshots: list[str] = []
            try:
                snaps = getattr(self.healer, "snapshot_store", None)
                if snaps is not None and hasattr(snaps, "_snapshots"):
                    snapshots = list(getattr(snaps, "_snapshots", {}).keys())[-16:]
                elif snaps is not None and hasattr(snaps, "list_snapshots"):
                    snapshots = list(snaps.list_snapshots())[-16:]
            except Exception:
                snapshots = []
            result = {"ok": True, "proposals": proposals, "snapshots": snapshots}
        elif cmd == "heal_patch_approve":
            pid = str(payload.get("id", "")).strip()
            found = False
            with self._heal_proposals_lock:
                for item in self._heal_proposals:
                    if pid and str(item.get("id", "")) == pid:
                        item["status"] = "approved"
                        pid = str(item.get("id", pid))
                        found = True
                        break
            if found:
                try:
                    if hasattr(self.governance_gate, "record_event"):
                        self.governance_gate.record_event("heal_patch_approve", {"id": pid})
                    elif hasattr(self.governance_gate, "record_audit"):
                        self.governance_gate.record_audit("heal_patch_approve", {"id": pid})
                except Exception:
                    pass
                result = {"ok": True, "id": pid, "status": "approved"}
            else:
                result = {"ok": False, "error": "proposal_not_found", "id": pid}
        elif cmd == "heal_patch_rollback":
            snap_id = str(payload.get("snapshot_id", "")).strip()
            snaps = getattr(self.healer, "snapshot_store", None)
            if snap_id and snaps is not None and (hasattr(snaps, "rollback") or hasattr(snaps, "restore")):
                try:
                    if hasattr(snaps, "rollback"):
                        rb_ok = bool(snaps.rollback(snap_id))
                    else:
                        rb_res = snaps.restore(snap_id)
                        rb_ok = True if rb_res is None else bool(rb_res)
                    if rb_ok:
                        result = {"ok": True, "rolled_back": True, "snapshot_id": snap_id}
                    else:
                        result = {"ok": False, "error": "snapshot_not_found", "snapshot_id": snap_id}
                except Exception as exc:
                    result = {"ok": False, "error": f"rollback_failed: {exc}"}
            else:
                result = {"ok": False, "error": "snapshot_not_found", "snapshot_id": snap_id}
        elif cmd == "firefox_mem_pressure":
            result = inspect_memory_pressure()
        elif cmd == "browser_inbox_list":
            with self._context_inbox_lock:
                items = list(reversed(self._context_inbox))
            result = {"ok": True, "count": len(items), "items": items}
        else:
            result = {"ok": False, "error": f"unknown_proc_cmd:{cmd}"}
        out: Dict[str, Any] = {
            "type": "proc_result",
            "command": cmd,
            "result": result,
            "ts_ms": int(time.time() * 1000),
        }
        if req_id is not None:
            out["request_id"] = req_id
        loop = self.ipc_bus._loop
        if loop is not None and loop.is_running():
            try:
                cur_loop = asyncio.get_running_loop()
            except RuntimeError:
                cur_loop = None
            if cur_loop is loop:
                loop.create_task(self.ipc_bus.publish("firefox.ext.proc_result", out, source="daemon"))
                return
        self.ipc_bus.publish_threadsafe("firefox.ext.proc_result", out, source="daemon")

    def _on_ai_prompt_event(self, envelope: Dict[str, Any]) -> None:
        raw_payload = envelope.get("payload", envelope)
        if not isinstance(raw_payload, dict):
            raw_payload = {}
        raw_ts = raw_payload.get("ts_ms")
        try:
            ts_ms = int(raw_ts) if raw_ts not in (None, "") else int(time.time() * 1000)
        except (TypeError, ValueError):
            ts_ms = int(time.time() * 1000)
        entry = {
            "prompt": str(raw_payload.get("prompt", ""))[:512],
            "url": str(raw_payload.get("url", ""))[:256],
            "title": str(raw_payload.get("title", ""))[:160],
            "ts_ms": ts_ms,
        }
        with self._ai_prompts_lock:
            self._recent_ai_prompts.append(entry)
            prompt_count = len(self._recent_ai_prompts)
        self.ipc_bus.publish_threadsafe(
            "firefox.ext.ai_prompt_ack",
            {
                "type": "ai_prompt_ack",
                "received": True,
                "prompt_count": prompt_count,
                "ts_ms": int(time.time() * 1000),
            },
            source="daemon",
        )

    def _push_telemetry_to_ide(self, kind: str, payload: Dict[str, Any]) -> None:
        now = time.monotonic()
        with self._ide_telemetry_lock:
            if (now - self._last_ide_telemetry_push) < 5.0:
                return
            self._last_ide_telemetry_push = now

        def _send() -> None:
            import os
            import pathlib
            import urllib.request
            try:
                summary = f"firefox_bridge:{str(kind)[:64]}: {json.dumps(payload)[:400]}"
                body = json.dumps({
                    "rca_summary": summary,
                    "source": "firefox_bridge",
                    "kind": str(kind)[:64],
                    "payload": payload,
                    "ts_ms": int(time.time() * 1000),
                }).encode("utf-8")
                headers = {"Content-Type": "application/json"}
                token = os.environ.get("HGB_IDE_TOKEN", "").strip()
                if not token:
                    tok_path = pathlib.Path.home() / ".hgb" / "ide_token"
                    if tok_path.is_file():
                        try:
                            token = tok_path.read_text(encoding="utf-8").strip()
                        except Exception:
                            token = ""
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                req = urllib.request.Request(
                    "http://127.0.0.1:4173/api/ide/telemetry_ingest",
                    data=body,
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=1.5):
                    pass
            except Exception:
                return

        t = threading.Thread(target=_send, name="hgb-ide-telemetry", daemon=True)
        t.start()

    def _on_context_inbox_event(self, envelope: Dict[str, Any]) -> None:
        topic = str(envelope.get("topic", ""))
        raw = envelope.get("payload", envelope)
        if not isinstance(raw, dict):
            raw = {}
        ev_type = str(raw.get("type") or topic.split(".")[-1] or "context")[:64]
        data = raw.get("data") if isinstance(raw.get("data"), dict) else raw
        entry: Dict[str, Any] = {
            "type": ev_type,
            "url": str(raw.get("url") or data.get("url") or "")[:300],
            "tab_id": raw.get("tab_id"),
            "ts_ms": int(time.time() * 1000),
        }
        if ev_type == "element_picked":
            entry["selector"] = str(data.get("selector", ""))[:240]
            entry["tag"] = str(data.get("tag", ""))[:40]
            entry["text"] = str(data.get("text", ""))[:240]
            entry["framework_hints"] = list(data.get("framework_hints") or [])[:8]
            entry["outer_html_excerpt"] = str(data.get("outer_html_excerpt", ""))[:600]
        elif ev_type == "tab_screenshot":
            entry["byte_len"] = int(raw.get("byte_len") or data.get("byte_len") or 0)
        elif ev_type == "macro_recorded":
            steps = data.get("steps") or raw.get("steps") or []
            entry["step_count"] = len(steps) if isinstance(steps, list) else 0
            entry["steps_preview"] = list(steps)[:8] if isinstance(steps, list) else []
        else:
            summary = {k: v for k, v in data.items() if k not in ("data_url", "dom_snapshot")}
            entry["summary"] = json.dumps(summary, default=str)[:800]
        with self._context_inbox_lock:
            self._context_inbox.append(entry)

    def _on_ide_signal_event(self, envelope: Dict[str, Any]) -> None:
        topic = str(envelope.get("topic", ""))
        raw = envelope.get("payload", envelope)
        if not isinstance(raw, dict):
            return
        kind = topic.split(".")[-1] or "browser_event"
        compact = {k: str(v)[:200] for k, v in raw.items() if k not in ("data_url", "dom_snapshot")}
        self._push_telemetry_to_ide(kind, compact)

    def start(self) -> None:
        if self._started:
            return
        self._stop_event.clear()
        self.ipc_bus.subscribe("firefox.ext.runtime_error", self._on_browser_error_event)
        self.ipc_bus.subscribe("browser.error", self._on_browser_error_event)
        self.ipc_bus.subscribe("firefox.ext.network_failure", self._on_ide_signal_event)
        self.ipc_bus.subscribe("firefox.ext.layout_thrash", self._on_ide_signal_event)
        self.ipc_bus.subscribe("firefox.ext.ai_prompt", self._on_ai_prompt_event)
        for inbox_topic in (
            "firefox.ext.element_picked",
            "firefox.ext.selection_context",
            "firefox.ext.page_context",
            "firefox.ext.page_intelligence",
            "firefox.ext.tab_screenshot",
            "firefox.ext.macro_recorded",
        ):
            self.ipc_bus.subscribe(inbox_topic, self._on_context_inbox_event)
        self.ipc_bus.subscribe("firefox.cmd.firefox_proc_list", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.firefox_proc_nice", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.firefox_proc_terminate", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.firefox_mem_pressure", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.heal_proposals_list", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.heal_patch_approve", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.heal_patch_rollback", self._on_host_proc_cmd)
        self.ipc_bus.subscribe("firefox.cmd.browser_inbox_list", self._on_host_proc_cmd)
        self.ipc_bus.start_in_background()
        if self.supervisor is not None:
            loop = self.ipc_bus._loop
            if loop is None or not loop.is_running():
                self.ipc_bus.stop_background()
                raise RuntimeError("LocalIpcBus event loop failed to start")
            try:
                asyncio.run_coroutine_threadsafe(self._start_live_firefox(), loop).result(timeout=45.0)
            except Exception:
                try:
                    asyncio.run_coroutine_threadsafe(self._stop_live_firefox(), loop).result(timeout=15.0)
                except Exception:
                    pass
                self.ipc_bus.stop_background()
                raise
        self.hmr_watcher.start()
        self._started = True

    def stop(self) -> None:
        self._stop_event.set()
        self.hmr_watcher.stop()
        with self._heal_threads_lock:
            threads = list(self._heal_threads)
            self._heal_threads.clear()
        for t in threads:
            if t.is_alive():
                t.join(timeout=2.0)

        loop = self.ipc_bus._loop
        if self.supervisor is not None or self.bidi_client is not None:
            if loop is not None and loop.is_running():
                try:
                    asyncio.run_coroutine_threadsafe(self._stop_live_firefox(), loop).result(timeout=15.0)
                except Exception:
                    pass
        try:
            self.ipc_bus.stop_background()
        except Exception:
            pass
        self._started = False

    def status(self) -> Dict[str, Any]:
        launch_flags: Optional[list[str]] = None
        if self.supervisor is not None:
            try:
                launch_flags = self.supervisor.build_firefox_launch_command()
            except FileNotFoundError:
                launch_flags = None
        with self._errors_lock:
            recent_error_count = len(self._recent_errors)
        with self._ai_prompts_lock:
            recent_ai_prompt_count = len(self._recent_ai_prompts)
        with self._context_inbox_lock:
            context_inbox_count = len(self._context_inbox)
        watchdog_active = bool(
            self.supervisor is not None
            and self.supervisor._watchdog_task is not None
            and not self.supervisor._watchdog_task.done()
        )
        return {
            "mode": self.config.mode,
            "started": self._started,
            "workspace_root": str(self.config.workspace_root),
            "ws_endpoint": f"ws://{self.ipc_bus.ws_host}:{self.ipc_bus.bound_ws_port}/",
            "unix_socket": str(self.ipc_bus.unix_socket_path),
            "debugger_server_port": self.config.debugger_server_port,
            "bidi_relay_active": self._bidi_relay is not None,
            "bidi_session_id": self.bidi_client.session_id if self.bidi_client is not None else None,
            "recent_error_count": recent_error_count,
            "recent_ai_prompts": recent_ai_prompt_count,
            "context_inbox_count": context_inbox_count,
            "watchdog_active": watchdog_active,
            "last_healing_state": self._last_healing_state,
            "firefox_launch_flags": launch_flags,
            "kill_switch_engaged": self.governance_gate.is_kill_switch_engaged(),
            "audit_chain_valid": self.governance_gate.verify_audit_chain(),
            "hmr": self.hmr_watcher.stats(),
        }

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.5)
        finally:
            self.stop()


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Hagibis-Firefox Symbiosis Bridge Daemon")
    p.add_argument("--mode", choices=("bridge", "headless", "headful"), default="bridge")
    p.add_argument("--watch", default=os.environ.get("HGB_WORKSPACE_ROOT", "/media/toshiba/Lexar/hagibis"))
    p.add_argument("--watch-subdir", action="append", default=[])
    p.add_argument("--ws-host", default="127.0.0.1")
    p.add_argument("--ws-port", type=int, default=8765)
    p.add_argument("--marionette-port", type=int, default=2828)
    p.add_argument("--remote-debugging-port", type=int, default=9222)
    p.add_argument("--debugger-server-port", type=int, default=0)
    p.add_argument("--otel-jsonl-sink", default=os.environ.get("HGB_OTEL_SINK"))
    p.add_argument("--max-firefox-rss-mb", type=int, default=1200)
    p.add_argument("--no-auto-heal", action="store_true")
    p.add_argument("--install-extension", action="store_true", help="Temporarily install bridge/extension via Marionette on startup")
    p.add_argument("--status-once", action="store_true", help="Start, print JSON status, and exit cleanly")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    daemon = HagibisFirefoxDaemon(
        BridgeDaemonConfig(
            mode=args.mode,
            workspace_root=Path(args.watch),
            watch_subdirs=tuple(args.watch_subdir),
            ws_host=args.ws_host,
            ws_port=args.ws_port,
            marionette_port=args.marionette_port,
            remote_debugging_port=args.remote_debugging_port,
            debugger_server_port=args.debugger_server_port,
            otel_jsonl_sink=Path(args.otel_jsonl_sink) if args.otel_jsonl_sink else None,
            max_firefox_rss_mb=args.max_firefox_rss_mb,
            auto_heal=not args.no_auto_heal,
            auto_install_extension=args.install_extension,
        )
    )

    def _sig_handler(_signum: int, _frame: Any) -> None:
        daemon.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    if args.status_once:
        daemon.start()
        try:
            print(json.dumps(daemon.status(), indent=2))
        finally:
            daemon.stop()
        return 0

    daemon.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
