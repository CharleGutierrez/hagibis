#!/usr/bin/env python3
"""Loopback Phase 5 E2E Dashboard + Shadow-DOM Wizard Demo Harness for HagibisActionEngine."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from bridge.action_engine import ActionFailureContext, HagibisActionEngine

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Hagibis E2E Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    .card { max-width: 560px; padding: 20px; border-radius: 10px; background: #1e293b; border: 1px solid #334155; }
    .badges { display: flex; gap: 10px; margin-bottom: 16px; }
    .badge { padding: 4px 10px; border-radius: 999px; font-size: 12px; background: #0b2545; border: 1px solid #38bdf8; }
    label { display: block; margin-top: 12px; font-size: 13px; color: #cbd5e1; }
    input, select { width: 100%; box-sizing: border-box; margin-top: 4px; padding: 8px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }
    button { margin-top: 16px; padding: 9px 16px; border-radius: 6px; border: 0; background: #38bdf8; color: #0f172a; font-weight: 600; cursor: pointer; }
    #result-summary { margin-top: 16px; padding: 12px; border-radius: 6px; background: #020617; color: #86efac; font-size: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Hagibis Control Dashboard</h1>
    <div class="badges">
      <span id="metrics-badge" class="badge">METRICS_LOADING</span>
      <span id="mock-status-badge" class="badge">MOCK_LOADING</span>
    </div>

    <section id="step-1">
      <h2>Step 1: Project Configuration</h2>
      <label for="project-name">Project Name</label>
      <input id="project-name" name="project" placeholder="Project name" autocomplete="off">
      <label for="env-select">Environment</label>
      <select id="env-select" name="env">
        <option value="prod">prod</option>
        <option value="staging">staging</option>
      </select>
      <button id="next-step-btn" type="button">Next Step</button>
    </section>

    <section id="step-2" style="display:none;">
      <h2>Step 2: Shadow DOM Confirmation</h2>
      <div id="confirm-shadow-host"></div>
      <pre id="result-summary"></pre>
    </section>
  </div>

  <script>
    (function () {
      let currentMockStatus = 'PENDING';

      const step1 = document.getElementById('step-1');
      const step2 = document.getElementById('step-2');
      const nextBtn = document.getElementById('next-step-btn');
      const shadowHost = document.getElementById('confirm-shadow-host');
      const shadowRoot = shadowHost.attachShadow({ mode: 'open' });

      const submitBtn = document.createElement('button');
      submitBtn.id = 'confirm-submit-btn';
      submitBtn.type = 'button';
      submitBtn.textContent = 'Submit Order';
      submitBtn.style.cssText = 'margin-top:8px;padding:9px 16px;border-radius:6px;border:0;background:#22c55e;color:#052e16;font-weight:700;cursor:pointer;';
      shadowRoot.appendChild(submitBtn);

      nextBtn.addEventListener('click', function () {
        step1.style.display = 'none';
        step2.style.display = 'block';
      });

      submitBtn.addEventListener('click', function () {
        const project = document.getElementById('project-name').value || '';
        const env = document.getElementById('env-select').value || 'prod';
        const summary = {
          project: project,
          env: env,
          mock_status: currentMockStatus,
          confirmed: true
        };
        window.__HGB_RESULT__ = summary;
        document.getElementById('result-summary').textContent = JSON.stringify(summary, null, 2);
      });

      Promise.all([
        fetch('/api/metrics').then(function (r) { return r.json(); }),
        fetch('/api/mocked-status').then(function (r) { return r.json(); })
      ]).then(function (results) {
        const metrics = results[0] || {};
        const mockData = results[1] || {};
        document.getElementById('metrics-badge').textContent =
          (metrics.status || 'UNKNOWN') + ' (' + (metrics.active_agents ?? 0) + ' agents)';
        currentMockStatus = String(mockData.status || 'UNKNOWN');
        document.getElementById('mock-status-badge').textContent = currentMockStatus;
        window.__HGB_DASHBOARD_READY__ = true;
        console.info('HGB_DASHBOARD_READY');
      }).catch(function (err) {
        document.getElementById('mock-status-badge').textContent = 'FETCH_ERROR';
        console.error('HGB_DASHBOARD_FETCH_ERROR', err);
      });
    })();
  </script>
</body>
</html>
"""


class _DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/metrics":
            self._send_json({"uptime_s": 1240, "active_agents": 3, "status": "HEALTHY"})
            return
        if path == "/api/mocked-status":
            self._send_json({"status": "UNMOCKED_ORIGIN", "tier": "fallback"})
            return
        if path in ("/", "/index.html"):
            body = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._send_json({"error": "not_found", "path": path}, status=404)


class DashboardDemoServer:
    """Loopback ThreadingHTTPServer serving the Phase 5 E2E Dashboard + Shadow-DOM Wizard."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        if host not in ("127.0.0.1", "::1"):
            raise ValueError(f"DashboardDemoServer is restricted to loopback hosts, got {host!r}")
        self.host = host
        self._requested_port = int(port)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("DashboardDemoServer is not started")
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "DashboardDemoServer":
        if self._httpd is not None:
            return self
        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), _DashboardHandler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="hgb-e2e-dashboard-demo",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        httpd, thread = self._httpd, self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def __enter__(self) -> "DashboardDemoServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _extract_dom_nodes(dom_payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    for key in ("nodes", "elements", "items"):
        val = dom_payload.get(key)
        if isinstance(val, list):
            return [n for n in val if isinstance(n, dict)]
    return []


async def run_e2e_dashboard_scenario(engine: HagibisActionEngine, base_url: str) -> Dict[str, Any]:
    """Executes the full Phase 5 E2E flow: mock, networkidle nav, semantic DOM, Shadow DOM, and self-recovery."""
    mock_body = json.dumps({"status": "MOCKED_BY_HAGIBIS", "tier": "sovereign"})
    await engine.mock_network_route(
        "/api/mocked-status",
        status_code=200,
        headers={"Content-Type": "application/json"},
        body=mock_body,
    )

    orig_recovery = engine.recovery_callback
    try:
        nav_res = await engine.navigate(base_url, wait_until="networkidle", allow_local_dev=True)
        if not nav_res.ok:
            raise RuntimeError(f"Dashboard navigation failed: {nav_res.detail}")

        # Verify mocked badge text once async fetch commits to DOM
        badge_deadline = time.monotonic() + 5.0
        mock_status_text = ""
        while True:
            badge_res = await engine.evaluate(
                "(document.getElementById('mock-status-badge') || {}).textContent || ''"
            )
            mock_status_text = str(badge_res.detail.get("value") or "").strip()
            if "MOCKED_BY_HAGIBIS" in mock_status_text:
                break
            if time.monotonic() >= badge_deadline:
                raise AssertionError(
                    f"Expected #mock-status-badge to contain 'MOCKED_BY_HAGIBIS', got {mock_status_text!r}"
                )
            await asyncio.sleep(0.05)

        dom_snapshot = await engine.extract_semantic_dom()
        dom_nodes = _extract_dom_nodes(dom_snapshot)
        semantic_node_count = int(dom_snapshot.get("count", len(dom_nodes))) if isinstance(dom_snapshot, dict) else len(dom_nodes)
        interactive_selectors = [
            str(n.get("selector") or n.get("id") or "")
            for n in dom_nodes
            if (n.get("selector") or n.get("id"))
            and (n.get("interactive") is True or str(n.get("tag", "")).lower() in ("input", "button", "select", "a"))
        ]

        type_res = await engine.type("#project-name", "Hagibis-Phoenix", human_like_delay=True)
        if not type_res.ok:
            raise RuntimeError(f"Typing project name failed: {type_res.detail}")

        next_res = await engine.click("#next-step-btn")
        if not next_res.ok:
            raise RuntimeError(f"Clicking #next-step-btn failed: {next_res.detail}")

        captured: Dict[str, Any] = {
            "screenshot_len": 0,
            "console_count": 0,
            "semantic_nodes": 0,
        }

        def _recover_to_shadow_submit(failure: ActionFailureContext) -> Dict[str, Any]:
            if not failure.screenshot_b64:
                raise AssertionError("Failure context missing screenshot_b64")
            if len(failure.console_logs) <= 0:
                raise AssertionError("Failure context missing console_logs")
            nodes = _extract_dom_nodes(failure.semantic_dom)
            if not failure.semantic_dom or (not nodes and not failure.semantic_dom.get("count")):
                raise AssertionError(f"Failure context missing semantic_dom nodes: {failure.semantic_dom!r}")
            captured["screenshot_len"] = len(failure.screenshot_b64)
            captured["console_count"] = len(failure.console_logs)
            captured["semantic_nodes"] = len(nodes) or int(failure.semantic_dom.get("count", 0))
            return {"action": "click", "selector": "#confirm-submit-btn"}

        engine.recovery_callback = _recover_to_shadow_submit
        rec_res = await engine.click("#nonexistent-confirm-btn", timeout_s=0.6)
        if not rec_res.ok or rec_res.detail.get("recovered") is not True:
            raise AssertionError(f"Expected self-recovery to succeed, got: ok={rec_res.ok}, detail={rec_res.detail}")

        summary_res = await engine.evaluate("JSON.stringify(window.__HGB_RESULT__ || null)")
        raw_summary = summary_res.detail.get("value")
        summary_obj = json.loads(raw_summary) if isinstance(raw_summary, str) else raw_summary

        return {
            "mock_status": mock_status_text,
            "semantic_node_count": semantic_node_count,
            "interactive_selectors": interactive_selectors,
            "failure_screenshot_len": captured["screenshot_len"],
            "failure_console_count": captured["console_count"],
            "failure_semantic_nodes": captured["semantic_nodes"],
            "recovered": bool(rec_res.detail.get("recovered")),
            "summary": summary_obj,
        }
    finally:
        engine.recovery_callback = orig_recovery
        await engine.clear_network_mocks()


if __name__ == "__main__":
    print(
        "Hagibis E2E Dashboard Demo Harness.\n"
        "Run against headless Firefox by starting FirefoxSessionSupervisor + WebDriverBiDiClient,\n"
        "subscribing to DEFAULT_BIDI_EVENTS, wrapping the client in HagibisActionEngine(client),\n"
        "and executing:\n"
        "    with DashboardDemoServer() as srv:\n"
        "        report = await run_e2e_dashboard_scenario(engine, srv.base_url)\n"
    )
