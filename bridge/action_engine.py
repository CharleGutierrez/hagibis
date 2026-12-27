#!/usr/bin/env python3
"""Pure Python 3.12 stdlib event-driven Action Execution Engine for Hagibis Firefox BiDi."""

from __future__ import annotations

import asyncio
import fnmatch
import inspect
import json
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from bridge.bidi_marionette_client import WebDriverBiDiClient

LOGGER = logging.getLogger("hagibis.bridge.action_engine")

_SHADOW_QUERY_HELPER = """
function queryDeep(root, sel) {
    if (!root) return null;
    try {
        const direct = root.querySelector(sel);
        if (direct) return { el: direct, inShadow: root !== document };
    } catch (_) {
        return null;
    }
    const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
    for (const node of all) {
        if (node.shadowRoot) {
            const hit = queryDeep(node.shadowRoot, sel);
            if (hit) return hit;
        }
    }
    return null;
}
"""


def _decode_remote_value(val: Any) -> Any:
    """Recursively converts a W3C WebDriver BiDi RemoteValue into plain Python values."""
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
        return [_decode_remote_value(item) for item in items] if isinstance(items, list) else []
    if vtype == "object":
        pairs = val.get("value")
        if isinstance(pairs, list):
            out: Dict[str, Any] = {}
            for entry in pairs:
                if isinstance(entry, list) and len(entry) == 2:
                    key = _decode_remote_value(entry[0])
                    out[str(key)] = _decode_remote_value(entry[1])
            return out
        return pairs if isinstance(pairs, dict) else {}
    return val.get("value", val)


def _extract_request_id(params: Dict[str, Any]) -> str:
    req = params.get("request")
    if isinstance(req, dict):
        rid = req.get("request")
        if rid is not None:
            return str(rid)
    return ""


def _extract_request_url(params: Dict[str, Any]) -> str:
    req = params.get("request")
    if isinstance(req, dict):
        url = req.get("url")
        if url is not None:
            return str(url)
    return ""


def _build_bidi_url_pattern(url_pattern: str) -> Dict[str, Any]:
    """Converts a concise route pattern into a W3C WebDriver BiDi network.URLPattern object."""
    cleaned = url_pattern.strip()
    if cleaned.startswith("/"):
        sp = urlsplit(cleaned)
        pat: Dict[str, Any] = {"type": "pattern", "pathname": sp.path or "/"}
        if sp.query:
            pat["search"] = sp.query
        return pat
    if "://" in cleaned:
        sp = urlsplit(cleaned)
        pat = {"type": "pattern"}
        if sp.scheme:
            pat["protocol"] = sp.scheme
        if sp.hostname:
            pat["hostname"] = sp.hostname
        if sp.port is not None:
            pat["port"] = str(sp.port)
        if sp.path:
            pat["pathname"] = sp.path
        if sp.query:
            pat["search"] = sp.query
        return pat
    return {"type": "string", "pattern": cleaned}


def _url_matches_pattern(request_url: str, rule_pattern: str) -> bool:
    """Matches an intercepted request URL against a registered mock route pattern."""
    cleaned = rule_pattern.strip()
    if not cleaned:
        return False
    req_parts = urlsplit(request_url)
    if cleaned.startswith("/"):
        rule_parts = urlsplit(cleaned)
        req_path = req_parts.path or "/"
        rule_path = rule_parts.path or "/"
        if not fnmatch.fnmatchcase(req_path, rule_path):
            return False
        if rule_parts.query:
            return fnmatch.fnmatchcase(req_parts.query, rule_parts.query)
        return True
    if "://" in cleaned:
        rule_parts = urlsplit(cleaned)
        if rule_parts.scheme and req_parts.scheme != rule_parts.scheme:
            return False
        if rule_parts.hostname and not fnmatch.fnmatchcase(req_parts.hostname or "", rule_parts.hostname):
            return False
        if rule_parts.port is not None and req_parts.port != rule_parts.port:
            return False
        if rule_parts.path and not fnmatch.fnmatchcase(req_parts.path or "/", rule_parts.path):
            return False
        if rule_parts.query and not fnmatch.fnmatchcase(req_parts.query, rule_parts.query):
            return False
        return True
    return fnmatch.fnmatchcase(request_url, cleaned) or cleaned in request_url


def _suggest_recovery_strategies(
    action: str,
    error_text: str,
    selector: Optional[str],
    console_logs: List[Dict[str, Any]],
) -> List[str]:
    strategies: List[str] = []
    lower_err = error_text.lower()
    if selector or "not_found" in lower_err or "timeout" in lower_err:
        strategies.append("retry_with_shadow_selector")
    if "obscured" in lower_err or "zero_rect" in lower_err or "scroll" in lower_err or action in ("click", "type"):
        strategies.append("scroll_and_recheck")
    if any(str(entry.get("level", "")).lower() in ("error", "warn", "warning") for entry in console_logs):
        strategies.append("inspect_console_errors")
    if "disabled" in lower_err:
        strategies.append("wait_for_enabled_state")
    if not strategies:
        strategies.append("inspect_semantic_dom")
    return strategies


@dataclass
class ActionFailureContext:
    action: str
    error: str
    selector: Optional[str]
    screenshot_b64: str
    console_logs: List[Dict[str, Any]]
    semantic_dom: Dict[str, Any]
    suggested_strategies: List[str]
    ts_ms: int


@dataclass
class ActionResult:
    ok: bool
    action: str
    detail: Dict[str, Any]
    duration_ms: float
    failure: Optional[ActionFailureContext] = None


class NetworkIdleTracker:
    """Event-driven tracker awaiting zero in-flight BiDi requests over a quiet window."""

    def __init__(self, bidi_client: WebDriverBiDiClient) -> None:
        self.bidi_client = bidi_client
        self.in_flight: set[str] = set()
        self._last_activity: float = time.monotonic()
        self._idle_event: asyncio.Event = asyncio.Event()
        self._idle_event.set()
        self._activity_event: asyncio.Event = asyncio.Event()

        self.bidi_client.on_event("network.beforeRequestSent", self._on_before_request)
        self.bidi_client.on_event("network.responseCompleted", self._on_request_finished)
        self.bidi_client.on_event("network.fetchError", self._on_request_finished)

    def _touch(self) -> None:
        self._last_activity = time.monotonic()
        self._activity_event.set()

    async def _on_before_request(self, event: Dict[str, Any]) -> None:
        params = event.get("params") if isinstance(event.get("params"), dict) else {}
        req_id = _extract_request_id(params)
        if req_id:
            self.in_flight.add(req_id)
            self._idle_event.clear()
        self._touch()

    async def _on_request_finished(self, event: Dict[str, Any]) -> None:
        params = event.get("params") if isinstance(event.get("params"), dict) else {}
        req_id = _extract_request_id(params)
        if req_id:
            self.in_flight.discard(req_id)
        if not self.in_flight:
            self._idle_event.set()
        self._touch()

    async def wait_for_idle(self, idle_ms: int = 300, timeout_s: float = 10.0) -> bool:
        """Waits purely via asyncio.Event until no requests are in flight for `idle_ms`."""
        idle_s = max(0.0, float(idle_ms) / 1000.0)
        deadline = time.monotonic() + max(0.0, float(timeout_s))

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False

            if self.in_flight:
                self._idle_event.clear()
                if not self.in_flight:
                    self._idle_event.set()
                    continue
                try:
                    await asyncio.wait_for(self._idle_event.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    return False
                continue

            quiet_elapsed = time.monotonic() - self._last_activity
            quiet_remaining = idle_s - quiet_elapsed
            if quiet_remaining <= 0:
                return True

            self._activity_event.clear()
            if self.in_flight:
                continue
            wait_budget = min(quiet_remaining, deadline - time.monotonic())
            if wait_budget <= 0:
                return not self.in_flight and (time.monotonic() - self._last_activity) >= idle_s
            try:
                await asyncio.wait_for(self._activity_event.wait(), timeout=wait_budget)
            except asyncio.TimeoutError:
                if not self.in_flight and (time.monotonic() - self._last_activity) >= idle_s:
                    return True
                if time.monotonic() >= deadline:
                    return False


class HagibisActionEngine:
    """Shadow-DOM-piercing, network-aware, self-recovering BiDi Action Execution Engine."""

    def __init__(
        self,
        bidi_client: WebDriverBiDiClient,
        *,
        context: Optional[str] = None,
        ipc_bus: Optional[Any] = None,
        recovery_callback: Optional[Callable[[ActionFailureContext], Any]] = None,
    ) -> None:
        self.bidi_client = bidi_client
        self.context: Optional[str] = context
        self.ipc_bus = ipc_bus
        self.recovery_callback = recovery_callback
        self.console_logs: deque[Dict[str, Any]] = deque(maxlen=64)
        self.network_tracker = NetworkIdleTracker(bidi_client)
        self._mock_rules: List[Dict[str, Any]] = []
        self._bg_tasks: set[asyncio.Task[Any]] = set()

        self.bidi_client.on_event("log.entryAdded", self._on_log_entry)
        self.bidi_client.on_event("network.beforeRequestSent", self._on_before_request_sent)

    def _track_task(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _on_log_entry(self, event: Dict[str, Any]) -> None:
        params = event.get("params") if isinstance(event.get("params"), dict) else {}
        stack = params.get("stackTrace") if isinstance(params.get("stackTrace"), dict) else {}
        frames = stack.get("callFrames") if isinstance(stack.get("callFrames"), list) else []
        entry: Dict[str, Any] = {
            "level": str(params.get("level", "info")).lower(),
            "type": str(params.get("type", "console")),
            "text": str(params.get("text", ""))[:1024],
            "ts_ms": int(params.get("timestamp") or time.time() * 1000),
        }
        if frames:
            entry["stack"] = [
                {
                    "functionName": f.get("functionName") or "<anon>",
                    "url": f.get("url"),
                    "lineNumber": f.get("lineNumber"),
                    "columnNumber": f.get("columnNumber"),
                }
                for f in frames[:8]
                if isinstance(f, dict)
            ]
        self.console_logs.append(entry)

    async def _on_before_request_sent(self, event: Dict[str, Any]) -> None:
        params = event.get("params") if isinstance(event.get("params"), dict) else {}
        if params.get("isBlocked") is not True:
            return
        request_id = _extract_request_id(params)
        if not request_id:
            return
        request_url = _extract_request_url(params)
        for rule in list(self._mock_rules):
            if _url_matches_pattern(request_url, rule["url_pattern"]):
                self._track_task(self._fulfill_mock_request(request_id, rule))
                return
        self._track_task(self._continue_unmatched_request(request_id))

    async def _fulfill_mock_request(self, request_id: str, rule: Dict[str, Any]) -> None:
        try:
            await self.bidi_client.provide_network_response(
                request_id,
                status_code=int(rule["status_code"]),
                headers=dict(rule.get("headers") or {}),
                body=rule.get("body", ""),
            )
        except Exception as exc:
            LOGGER.warning("Failed to fulfill mocked request %s: %s", request_id, exc)

    async def _continue_unmatched_request(self, request_id: str) -> None:
        try:
            await self.bidi_client.continue_network_request(request_id)
        except Exception as exc:
            LOGGER.warning("Failed to continue intercepted request %s: %s", request_id, exc)

    async def resolve_context(self) -> str:
        if self.context:
            return self.context
        contexts = await self.bidi_client.get_tree()
        for node in contexts:
            if isinstance(node, dict) and node.get("context"):
                self.context = str(node["context"])
                return self.context
        raise RuntimeError("No active WebDriver BiDi browsing context found")

    async def navigate(
        self,
        url: str,
        *,
        wait_until: str = "networkidle",
        idle_ms: int = 300,
        timeout_s: float = 15.0,
        allow_local_dev: bool = False,
        _allow_recovery: bool = True,
    ) -> ActionResult:
        t0 = time.monotonic()
        mode = wait_until.lower().strip()
        if mode not in ("complete", "interactive", "none", "networkidle"):
            raise ValueError(f"Unsupported wait_until mode: {wait_until!r}")
        bidi_wait = "complete" if mode == "networkidle" else mode
        deadline = t0 + max(0.1, float(timeout_s))

        try:
            ctx = await self.resolve_context()
            remaining = max(0.05, deadline - time.monotonic())
            nav_res = await asyncio.wait_for(
                self.bidi_client.navigate(ctx, url, wait=bidi_wait, allow_local_dev=allow_local_dev),
                timeout=remaining,
            )
            detail: Dict[str, Any] = {
                "url": url,
                "wait_until": mode,
                "navigation": nav_res,
            }
            if mode == "networkidle":
                idle_remaining = max(0.0, deadline - time.monotonic())
                idle_ok = await self.network_tracker.wait_for_idle(idle_ms=idle_ms, timeout_s=idle_remaining)
                detail["network_idle"] = idle_ok
            return ActionResult(
                ok=True,
                action="navigate",
                detail=detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "navigate",
                exc,
                selector=None,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=_allow_recovery,
                timeout_s=timeout_s,
            )

    async def wait_for_interactable(self, selector: str, *, timeout_s: float = 10.0) -> Dict[str, Any]:
        """Waits until `selector` (including inside open Shadow DOMs) is visible, enabled, and clickable."""
        ctx = await self.resolve_context()
        fn = (
            "(selector) => {\n"
            + _SHADOW_QUERY_HELPER
            + """
            const found = queryDeep(document, selector);
            if (!found) return JSON.stringify({ ready: false, reason: 'not_found' });
            const el = found.el;
            if (!el.isConnected) return JSON.stringify({ ready: false, reason: 'detached' });

            const style = window.getComputedStyle(el);
            if (!style) return JSON.stringify({ ready: false, reason: 'no_style' });
            if (style.display === 'none') return JSON.stringify({ ready: false, reason: 'display_none' });
            if (style.visibility === 'hidden' || style.visibility === 'collapse') {
                return JSON.stringify({ ready: false, reason: 'visibility_hidden' });
            }
            const opacity = parseFloat(style.opacity);
            if (!Number.isNaN(opacity) && opacity <= 0) {
                return JSON.stringify({ ready: false, reason: 'opacity_zero' });
            }
            if (el.disabled === true || (el.getAttribute && el.getAttribute('aria-disabled') === 'true')) {
                return JSON.stringify({ ready: false, reason: 'disabled' });
            }

            try {
                el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
            } catch (_) {
                try { el.scrollIntoView({ block: 'center', inline: 'center' }); } catch (_) {}
            }

            const r = el.getBoundingClientRect();
            if (!r || r.width <= 0 || r.height <= 0) {
                return JSON.stringify({ ready: false, reason: 'zero_rect' });
            }

            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            const hitEl = document.elementFromPoint(cx, cy);

            function isAcceptableHit(hit, target) {
                if (!hit) return false;
                if (hit === target) return true;
                if (target.contains && target.contains(hit)) return true;
                let cur = target;
                while (cur) {
                    const root = cur.getRootNode ? cur.getRootNode() : null;
                    if (root && root.host) {
                        const host = root.host;
                        if (hit === host) return true;
                        if (cur !== target && host.contains && host.contains(hit)) return true;
                        cur = host;
                    } else {
                        break;
                    }
                }
                return false;
            }

            if (!isAcceptableHit(hitEl, el)) {
                return JSON.stringify({
                    ready: false,
                    reason: 'obscured',
                    hitTag: hitEl && hitEl.tagName ? hitEl.tagName.toLowerCase() : null,
                    cx,
                    cy
                });
            }

            return JSON.stringify({
                ready: true,
                cx: Math.round(cx * 100) / 100,
                cy: Math.round(cy * 100) / 100,
                rect: { x: r.x, y: r.y, left: r.left, top: r.top, width: r.width, height: r.height },
                tag: el.tagName ? el.tagName.toLowerCase() : '',
                type: el.getAttribute ? (el.getAttribute('type') || '') : (el.type || ''),
                inShadow: Boolean(found.inShadow)
            });
        }"""
        )

        deadline = time.monotonic() + max(0.0, float(timeout_s))
        last_reason = "not_found"
        poll_interval = 0.025

        while True:
            res = await self.bidi_client.call_function(
                ctx,
                fn,
                [{"type": "string", "value": selector}],
                await_promise=False,
            )
            raw = _decode_remote_value(res.get("result"))
            state = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
            if state.get("ready") is True:
                return {
                    "cx": float(state["cx"]),
                    "cy": float(state["cy"]),
                    "rect": dict(state.get("rect") or {}),
                    "tag": str(state.get("tag", "")),
                    "type": str(state.get("type", "")),
                    "inShadow": bool(state.get("inShadow", False)),
                }
            last_reason = str(state.get("reason", "not_ready"))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Element {selector!r} not interactable within {timeout_s:.2f}s (last_reason={last_reason})"
                )
            await asyncio.sleep(min(poll_interval, remaining))
            poll_interval = min(0.06, poll_interval * 1.25)

    async def _dispatch_mouse_click(self, ctx: str, x: float, y: float) -> None:
        await self.bidi_client.move_mouse_bezier(ctx, x, y)
        await self.bidi_client.send(
            "input.performActions",
            {
                "context": ctx,
                "actions": [
                    {
                        "type": "pointer",
                        "id": "hgb_mouse",
                        "parameters": {"pointerType": "mouse"},
                        "actions": [
                            {"type": "pointerDown", "button": 0},
                            {"type": "pause", "duration": 20},
                            {"type": "pointerUp", "button": 0},
                        ],
                    }
                ],
            },
        )

    async def click(
        self,
        selector: Optional[str] = None,
        *,
        coordinates: Optional[Tuple[float, float]] = None,
        timeout_s: float = 10.0,
        _allow_recovery: bool = True,
    ) -> ActionResult:
        if selector is None and coordinates is None:
            raise ValueError("click() requires either `selector` or `coordinates`")
        t0 = time.monotonic()
        try:
            ctx = await self.resolve_context()
            detail: Dict[str, Any] = {}
            if selector is not None:
                info = await self.wait_for_interactable(selector, timeout_s=timeout_s)
                x, y = info["cx"], info["cy"]
                detail.update(
                    {
                        "selector": selector,
                        "tag": info["tag"],
                        "inShadow": info["inShadow"],
                    }
                )
            else:
                assert coordinates is not None
                x, y = float(coordinates[0]), float(coordinates[1])
            await self._dispatch_mouse_click(ctx, x, y)
            detail["x"] = x
            detail["y"] = y
            return ActionResult(
                ok=True,
                action="click",
                detail=detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "click",
                exc,
                selector=selector,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=_allow_recovery,
                timeout_s=timeout_s,
            )

    async def type(
        self,
        selector: str,
        text: str,
        *,
        human_like_delay: bool = True,
        clear_first: bool = False,
        timeout_s: float = 10.0,
        _allow_recovery: bool = True,
    ) -> ActionResult:
        t0 = time.monotonic()
        is_password = False
        try:
            ctx = await self.resolve_context()
            info = await self.wait_for_interactable(selector, timeout_s=timeout_s)
            is_password = str(info.get("type", "")).lower() == "password"
            await self._dispatch_mouse_click(ctx, info["cx"], info["cy"])

            prep_fn = (
                "(selector, shouldClear) => {\n"
                + _SHADOW_QUERY_HELPER
                + """
                const found = queryDeep(document, selector);
                if (!found || !found.el) return false;
                const el = found.el;
                if (typeof el.focus === 'function') el.focus();
                if (shouldClear) {
                    if ('value' in el) {
                        el.value = '';
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                        el.dispatchEvent(new Event('change', { bubbles: true }));
                    } else if (el.isContentEditable) {
                        el.textContent = '';
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                    }
                }
                return true;
            }"""
            )
            await self.bidi_client.call_function(
                ctx,
                prep_fn,
                [
                    {"type": "string", "value": selector},
                    {"type": "boolean", "value": bool(clear_first)},
                ],
                await_promise=False,
            )

            min_ms, max_ms = (12, 35) if human_like_delay else (1, 4)
            await self.bidi_client.type_text(ctx, text, min_delay_ms=min_ms, max_delay_ms=max_ms)

            return ActionResult(
                ok=True,
                action="type",
                detail={
                    "selector": selector,
                    "text": "[REDACTED]" if is_password else text,
                    "masked": is_password,
                    "length": len(text),
                    "clear_first": bool(clear_first),
                    "inShadow": info["inShadow"],
                },
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "type",
                exc,
                selector=selector,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=_allow_recovery,
                timeout_s=timeout_s,
                secret_text=text if is_password else None,
            )

    async def scroll(
        self,
        selector: Optional[str] = None,
        *,
        delta_x: int = 0,
        delta_y: int = 0,
    ) -> ActionResult:
        t0 = time.monotonic()
        try:
            ctx = await self.resolve_context()
            fn = (
                "(selector, dx, dy) => {\n"
                + _SHADOW_QUERY_HELPER
                + """
                if (selector) {
                    const found = queryDeep(document, selector);
                    if (!found || !found.el) {
                        return JSON.stringify({ ok: false, reason: 'not_found' });
                    }
                    const el = found.el;
                    try {
                        el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
                    } catch (_) {
                        el.scrollIntoView({ block: 'center', inline: 'center' });
                    }
                    if (dx || dy) {
                        if (typeof el.scrollBy === 'function') {
                            el.scrollBy(dx, dy);
                        } else {
                            window.scrollBy(dx, dy);
                        }
                    }
                    return JSON.stringify({
                        ok: true,
                        inShadow: Boolean(found.inShadow),
                        scrollX: window.scrollX || 0,
                        scrollY: window.scrollY || 0
                    });
                }
                window.scrollBy(dx, dy);
                return JSON.stringify({
                    ok: true,
                    scrollX: window.scrollX || 0,
                    scrollY: window.scrollY || 0
                });
            }"""
            )
            args: List[Dict[str, Any]] = [
                {"type": "string", "value": selector} if selector is not None else {"type": "null"},
                {"type": "number", "value": int(delta_x)},
                {"type": "number", "value": int(delta_y)},
            ]
            res = await self.bidi_client.call_function(ctx, fn, args, await_promise=False)
            raw = _decode_remote_value(res.get("result"))
            parsed = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
            if parsed.get("ok") is False:
                raise RuntimeError(f"Scroll target not found: {selector!r}")
            detail = {"selector": selector, "delta_x": int(delta_x), "delta_y": int(delta_y), **parsed}
            return ActionResult(
                ok=True,
                action="scroll",
                detail=detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "scroll",
                exc,
                selector=selector,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=False,
                timeout_s=5.0,
            )

    async def drag_and_drop(
        self,
        src_selector: str,
        dst_selector: str,
        *,
        timeout_s: float = 10.0,
        _allow_recovery: bool = True,
    ) -> ActionResult:
        t0 = time.monotonic()
        try:
            ctx = await self.resolve_context()
            src = await self.wait_for_interactable(src_selector, timeout_s=timeout_s)
            dst = await self.wait_for_interactable(dst_selector, timeout_s=timeout_s)
            await self.bidi_client.drag_and_drop(ctx, (src["cx"], src["cy"]), (dst["cx"], dst["cy"]))
            return ActionResult(
                ok=True,
                action="drag_and_drop",
                detail={
                    "src_selector": src_selector,
                    "dst_selector": dst_selector,
                    "src_xy": [src["cx"], src["cy"]],
                    "dst_xy": [dst["cx"], dst["cy"]],
                },
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "drag_and_drop",
                exc,
                selector=src_selector,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=_allow_recovery,
                timeout_s=timeout_s,
            )

    async def evaluate(
        self,
        js_string: str,
        *,
        sandbox: Optional[str] = None,
        await_promise: bool = True,
        _allow_recovery: bool = True,
    ) -> ActionResult:
        t0 = time.monotonic()
        try:
            ctx = await self.resolve_context()
            res = await self.bidi_client.evaluate(
                ctx,
                js_string,
                await_promise=await_promise,
                sandbox=sandbox,
            )
            if isinstance(res, dict) and res.get("type") == "exception":
                exc_details = res.get("exceptionDetails") or {}
                raise RuntimeError(f"JavaScript exception: {exc_details.get('text', exc_details)}")
            raw_result = res.get("result") if isinstance(res, dict) else res
            decoded = _decode_remote_value(raw_result)
            return ActionResult(
                ok=True,
                action="evaluate",
                detail={
                    "value": decoded,
                    "raw_type": raw_result.get("type") if isinstance(raw_result, dict) else type(decoded).__name__,
                },
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception as exc:
            return await self._handle_failure(
                "evaluate",
                exc,
                selector=None,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                allow_recovery=_allow_recovery,
                timeout_s=10.0,
            )

    async def extract_semantic_dom(self, max_nodes: int = 120) -> Dict[str, Any]:
        ctx = await self.resolve_context()
        return await self.bidi_client.extract_semantic_dom(ctx, max_nodes=max_nodes)

    async def mock_network_route(
        self,
        url_pattern: str,
        *,
        status_code: int = 200,
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
    ) -> str:
        pattern_obj = _build_bidi_url_pattern(url_pattern)
        intercept_id = await self.bidi_client.add_network_intercept(
            ["beforeRequestSent"],
            url_patterns=[pattern_obj],
        )
        self._mock_rules.append(
            {
                "intercept_id": intercept_id,
                "url_pattern": url_pattern,
                "status_code": int(status_code),
                "headers": dict(headers or {}),
                "body": body,
            }
        )
        return intercept_id

    async def clear_network_mocks(self) -> None:
        rules = list(self._mock_rules)
        self._mock_rules.clear()
        for rule in rules:
            intercept_id = rule.get("intercept_id")
            if not intercept_id:
                continue
            try:
                await self.bidi_client.remove_network_intercept(str(intercept_id))
            except Exception as exc:
                LOGGER.debug("Failed removing network intercept %s: %s", intercept_id, exc)

    def _publish_failure(self, failure_ctx: ActionFailureContext) -> None:
        if self.ipc_bus is None:
            return
        payload = {
            "action": failure_ctx.action,
            "error": failure_ctx.error,
            "selector": failure_ctx.selector,
            "screenshot_b64_len": len(failure_ctx.screenshot_b64),
            "console_log_count": len(failure_ctx.console_logs),
            "suggested_strategies": failure_ctx.suggested_strategies,
            "ts_ms": failure_ctx.ts_ms,
        }
        pub_ts = getattr(self.ipc_bus, "publish_threadsafe", None)
        if callable(pub_ts):
            pub_ts("firefox.action.failure", payload, source="action_engine")
            return
        pub = getattr(self.ipc_bus, "publish", None)
        if callable(pub):
            res = pub("firefox.action.failure", payload, source="action_engine")
            if inspect.isawaitable(res):
                self._track_task(res)

    async def _handle_failure(
        self,
        action: str,
        exc: Exception,
        *,
        selector: Optional[str],
        elapsed_ms: float,
        allow_recovery: bool,
        timeout_s: float,
        secret_text: Optional[str] = None,
    ) -> ActionResult:
        err_msg = str(exc) or exc.__class__.__name__
        if secret_text:
            err_msg = err_msg.replace(secret_text, "[REDACTED]")

        screenshot_b64 = ""
        semantic_dom: Dict[str, Any] = {}
        try:
            ctx = await self.resolve_context()
        except Exception:
            ctx = None

        if ctx is not None:
            try:
                shot = await self.bidi_client.capture_screenshot(ctx)
                screenshot_b64 = shot if isinstance(shot, str) else ""
            except Exception:
                screenshot_b64 = ""
            try:
                dom = await self.extract_semantic_dom(max_nodes=80)
                semantic_dom = dom if isinstance(dom, dict) else {}
            except Exception:
                semantic_dom = {}

        console_snapshot = list(self.console_logs)
        strategies = _suggest_recovery_strategies(action, err_msg, selector, console_snapshot)
        failure_ctx = ActionFailureContext(
            action=action,
            error=err_msg,
            selector=selector,
            screenshot_b64=screenshot_b64,
            console_logs=console_snapshot,
            semantic_dom=semantic_dom,
            suggested_strategies=strategies,
            ts_ms=int(time.time() * 1000),
        )
        self._publish_failure(failure_ctx)

        if allow_recovery and self.recovery_callback is not None:
            try:
                directive = self.recovery_callback(failure_ctx)
                if inspect.isawaitable(directive):
                    directive = await directive
            except Exception as cb_exc:
                LOGGER.warning("recovery_callback raised during %s failure: %s", action, cb_exc)
                directive = None

            if isinstance(directive, dict):
                rec_action = str(directive.get("action", "")).lower().strip()
                rec_res: Optional[ActionResult] = None
                rec_timeout = float(directive.get("timeout_s", max(timeout_s, 5.0)))
                if rec_action == "click":
                    coords = directive.get("coordinates")
                    coord_pair = (float(coords[0]), float(coords[1])) if isinstance(coords, (list, tuple)) and len(coords) == 2 else None
                    rec_res = await self.click(
                        directive.get("selector"),
                        coordinates=coord_pair,
                        timeout_s=rec_timeout,
                        _allow_recovery=False,
                    )
                elif rec_action == "type" and directive.get("selector") is not None:
                    rec_res = await self.type(
                        str(directive["selector"]),
                        str(directive.get("text", "")),
                        human_like_delay=bool(directive.get("human_like_delay", True)),
                        clear_first=bool(directive.get("clear_first", False)),
                        timeout_s=rec_timeout,
                        _allow_recovery=False,
                    )

                if rec_res is not None:
                    rec_res.detail["recovered"] = bool(rec_res.ok)
                    rec_res.detail["original_action"] = action
                    rec_res.detail["original_selector"] = selector
                    rec_res.failure = failure_ctx
                    rec_res.duration_ms += elapsed_ms
                    return rec_res

        return ActionResult(
            ok=False,
            action=action,
            detail={"error": err_msg, "selector": selector, "recovered": False},
            duration_ms=elapsed_ms,
            failure=failure_ctx,
        )


__all__ = [
    "ActionFailureContext",
    "ActionResult",
    "NetworkIdleTracker",
    "HagibisActionEngine",
]
