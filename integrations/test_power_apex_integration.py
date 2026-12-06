#!/usr/bin/env python3
"""End-to-end integration tests for MS Power Platform <-> Oracle APEX ORDS bridge.

Validates:
- ORDS SQL modules, PL/SQL package definitions, Swagger 2.0, OpenAPI 3.0.1, Adaptive Cards v1.5
- Mojo C-ABI partition health, Fibonacci jittered backoff, and P95 latency statistics
- W3C `traceparent` continuity across Power Platform webhooks, ORDS operations, and OTel sinks
- Dual-plane network partition resilience:
    1) Cloud-to-on-prem Oracle APEX ORDS outage -> DEGRADED_APEX_PARTITION, offline SQLite WAL queue,
       circuit-breaker OPEN -> HALF_OPEN -> CLOSED recovery & replay
    2) Power Platform cloud outage -> DEGRADED_CLOUD_PARTITION, webhook spool + replay
    3) Simultaneous dual outage -> ISOLATED_LOCAL_SPOOL + full reconciliation replay
- Inbound Power Automate HMAC verification and replay nonce protection
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oracle_apex import (  # noqa: E402
    ApexOtelStreamer,
    ApexStreamerConfig,
    OracleApexOrdsClient,
    OrdsClientConfig,
)
from integrations.power_platform import (  # noqa: E402
    CB_CLOSED,
    CB_OPEN,
    PowerApexFederationConfig,
    PowerApexFederationOrchestrator,
    compute_hmac_sha256_signature,
    verify_hmac_sha256_signature,
)
from integrations.resilience import (  # noqa: E402
    MojoPowerApexKernelBridge,
    PARTITION_APEX_DOWN,
    PARTITION_CLOUD_DOWN,
    PARTITION_HEALTHY,
    PARTITION_ISOLATED,
)

try:
    import yaml  # type: ignore
except Exception:
    yaml = None

SHARED_SECRET = "power-apex-shared-enterprise-secret-2026"


class _ReusableServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _DualPlaneHarness:
    """In-process dual HTTP/1.1 servers simulating on-prem Oracle APEX ORDS and cloud Power Automate."""

    def __init__(self, secret: str) -> None:
        self.secret = secret
        self.apex_up = True
        self.cloud_up = True
        self.lock = threading.Lock()
        self.apex_hits: List[Dict[str, Any]] = []
        self.cloud_hits: List[Dict[str, Any]] = []
        self.seen_nonces: set[str] = set()

        parent = self

        class ApexHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if not parent.apex_up:
                    self._send(503, {"error": "oracle ords unreachable"})
                    return
                with parent.lock:
                    parent.apex_hits.append(
                        {"method": "GET", "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}}
                    )
                self._send(200, {"items": [{"channel_id": "POWER_AUTOMATE", "circuit_state": "CLOSED"}]})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                if not parent.apex_up:
                    self._send(503, {"error": "oracle ords partition outage"})
                    return
                sig = self.headers.get("X-Hagibis-Signature-256", "")
                if not verify_hmac_sha256_signature(parent.secret, raw_body, sig):
                    self._send(401, {"error": "bad hmac"})
                    return
                data = json.loads(raw_body.decode("utf-8"))
                if self.path.endswith("/v1/power-platform/approvals"):
                    nonce = str(data.get("nonce") or "")
                    with parent.lock:
                        if nonce in parent.seen_nonces:
                            self._send(409, {"status": "replay_rejected"})
                            return
                        parent.seen_nonces.add(nonce)
                with parent.lock:
                    parent.apex_hits.append(
                        {
                            "method": "POST",
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": data,
                        }
                    )
                self._send(201, {"status": "accepted", "traceparent": self.headers.get("traceparent", "")})

        class CloudHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                if not parent.cloud_up:
                    self._send(502, {"error": "power automate cloud outage"})
                    return
                sig = self.headers.get("X-Hagibis-Signature-256", "")
                if not verify_hmac_sha256_signature(parent.secret, raw_body, sig):
                    self._send(401, {"error": "bad cloud hmac"})
                    return
                data = json.loads(raw_body.decode("utf-8"))
                with parent.lock:
                    parent.cloud_hits.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": data,
                        }
                    )
                self._send(202, {"accepted": True})

        self.apex_srv = _ReusableServer(("127.0.0.1", 0), ApexHandler)
        self.cloud_srv = _ReusableServer(("127.0.0.1", 0), CloudHandler)
        self.apex_port = self.apex_srv.server_address[1]
        self.cloud_port = self.cloud_srv.server_address[1]
        self.apex_url = f"http://127.0.0.1:{self.apex_port}/ords/hagibis"
        self.cloud_url = f"http://127.0.0.1:{self.cloud_port}/workflows/hagibis"

        threading.Thread(target=self.apex_srv.serve_forever, daemon=True).start()
        threading.Thread(target=self.cloud_srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.apex_srv.shutdown()
        self.apex_srv.server_close()
        self.cloud_srv.shutdown()
        self.cloud_srv.server_close()


class TestPowerPlatformOracleApexIntegration(unittest.TestCase):
    def test_01_connector_specs_cards_plsql_and_mojo_kernel(self) -> None:
        swagger_path = _REPO_ROOT / "integrations/power_platform/connectors/oracle_apex_ords_connector.swagger.json"
        openapi_path = _REPO_ROOT / "integrations/power_platform/connectors/oracle_apex_ords_openapi.yaml"
        card_path = _REPO_ROOT / "integrations/power_platform/adaptive_cards/power_apex_sync_card.json"
        plsql_path = _REPO_ROOT / "integrations/oracle_apex/plsql/hgb_power_platform_pkg.sql"
        ords_path = _REPO_ROOT / "integrations/oracle_apex/ords/hagibis_ords_power_platform_bridge.sql"

        swagger = json.loads(swagger_path.read_text(encoding="utf-8"))
        self.assertEqual(swagger["swagger"], "2.0")
        for required_path in (
            "/v1/power-platform/events",
            "/v1/power-platform/approvals",
            "/v1/power-platform/workflow-trigger",
            "/v1/power-platform/outbox/replay",
            "/v1/power-platform/circuit-state",
            "/v1/otel/metrics",
            "/hagibis/v1/copilot/report",
            "/hagibis/v1/mcp/nl-query",
        ):
            self.assertIn(required_path, swagger["paths"])

        openapi_raw = openapi_path.read_text(encoding="utf-8")
        if yaml is not None:
            doc = yaml.safe_load(openapi_raw)
            self.assertTrue(str(doc["openapi"]).startswith("3.0"))
            self.assertIn("/v1/power-platform/events", doc["paths"])
        else:
            self.assertIn("openapi: 3.0.1", openapi_raw)
            self.assertIn("/v1/power-platform/events:", openapi_raw)

        card = json.loads(card_path.read_text(encoding="utf-8"))
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertEqual(card["version"], "1.5")

        plsql_src = plsql_path.read_text(encoding="utf-8")
        ords_src = ords_path.read_text(encoding="utf-8")
        self.assertIn("CREATE OR REPLACE PACKAGE HGB_POWER_PLATFORM_PKG", plsql_src)
        self.assertIn("HGB_POWER_PLATFORM_OUTBOX", plsql_src)
        self.assertIn("hagibis.powerplatform.v1", ords_src)
        self.assertIn("otel/oss-office-events", ords_src)

        kernel = MojoPowerApexKernelBridge()
        self.assertTrue(
            kernel.is_accelerated,
            "Expected compiled libhgb_mojo_power_apex.so to load cleanly via ctypes",
        )
        stats = kernel.batch_latency_stats([5.0, 12.0, 18.0, 42.0, 99.0])
        self.assertTrue(stats["accelerated"])
        self.assertAlmostEqual(stats["mean_ms"], 35.2, places=3)
        self.assertEqual(stats["max_ms"], 99.0)
        self.assertEqual(kernel.partition_mode(0.0, 0.0, 50.0, 50.0), PARTITION_HEALTHY)
        self.assertEqual(kernel.partition_mode(0.8, 0.0, 50.0, 50.0), PARTITION_APEX_DOWN)
        self.assertEqual(kernel.partition_mode(0.0, 0.8, 50.0, 50.0), PARTITION_CLOUD_DOWN)
        self.assertEqual(kernel.partition_mode(0.8, 0.8, 50.0, 50.0), PARTITION_ISOLATED)

    def test_02_bidirectional_w3c_tracing_partition_recovery_and_replay_defense(self) -> None:
        harness = _DualPlaneHarness(SHARED_SECRET)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                orch = PowerApexFederationOrchestrator(
                    PowerApexFederationConfig(
                        ords_base_url=harness.apex_url,
                        power_webhook_url=harness.cloud_url,
                        hmac_secret=SHARED_SECRET,
                        state_dir=Path(tmp) / "bridge_state",
                        failure_threshold=2,
                        recovery_timeout_secs=0.15,
                        retry_attempts=1,
                    )
                )
                try:
                    # 1. Healthy bidirectional flow preserves single trace_id across ORDS + Power Automate
                    trace_id = "abcdef0123456789abcdef0123456789"
                    parent_tp = f"00-{trace_id}-1111222233334444-01"
                    res1 = orch.dispatch_bidirectional_event(
                        event_type="vm_scale_out",
                        payload={"vm_id": "vm-01", "vcpus": 4},
                        parent_traceparent=parent_tp,
                        correlation_id="corr-healthy-1",
                    )
                    self.assertEqual(res1["partition_mode"], PARTITION_HEALTHY)
                    self.assertEqual(res1["trace_id"], trace_id)
                    self.assertTrue(res1["ords_result"]["ok"])
                    self.assertTrue(res1["power_result"]["delivered"])
                    self.assertTrue(res1["apex_traceparent"].startswith(f"00-{trace_id}-"))
                    self.assertTrue(res1["power_traceparent"].startswith(f"00-{trace_id}-"))
                    self.assertNotEqual(res1["apex_traceparent"], res1["power_traceparent"])

                    # 2. Simulate on-prem Oracle APEX partition -> trips apex circuit, queues to SQLite WAL
                    harness.apex_up = False
                    res_a1 = orch.dispatch_bidirectional_event(
                        event_type="apex_partition_test_1",
                        payload={"seq": 1},
                        correlation_id="corr-part-a1",
                    )
                    res_a2 = orch.dispatch_bidirectional_event(
                        event_type="apex_partition_test_2",
                        payload={"seq": 2},
                        correlation_id="corr-part-a2",
                    )
                    self.assertFalse(res_a1["ords_result"]["ok"])
                    self.assertTrue(res_a1["ords_result"]["queued_offline"])
                    self.assertEqual(res_a2["ords_result"]["circuit_state"], CB_OPEN)
                    self.assertEqual(res_a2["partition_mode"], PARTITION_APEX_DOWN)
                    # Power Automate still receives alerts & traces while APEX is partitioned
                    self.assertTrue(res_a2["power_result"]["delivered"])
                    self.assertGreaterEqual(orch.ords_client.pending_queue_count(), 2)

                    # 3. Simultaneous cloud outage -> ISOLATED_LOCAL_SPOOL
                    harness.cloud_up = False
                    orch.dispatch_bidirectional_event("both_down_1", {"seq": 3}, correlation_id="corr-both-1")
                    res_both = orch.dispatch_bidirectional_event(
                        "both_down_2", {"seq": 4}, correlation_id="corr-both-2"
                    )
                    self.assertEqual(res_both["partition_mode"], PARTITION_ISOLATED)
                    self.assertEqual(orch.power_sink.circuit_breaker.state, CB_OPEN)
                    self.assertGreater(orch.power_sink.pending_spool_count(), 0)

                    # 4. Bring both planes back online after recovery timeout & test signed callback + replay
                    harness.apex_up = True
                    harness.cloud_up = True
                    time.sleep(0.20)

                    cb_body = json.dumps(
                        {
                            "correlation_id": "corr-callback-recover",
                            "card_action": "approve_and_sync",
                            "operator_id": "admin@hagibis.local",
                            "nonce": "nonce-unique-recover-001",
                            "traceparent": res1["root_traceparent"],
                        }
                    ).encode("utf-8")
                    cb_sig = compute_hmac_sha256_signature(SHARED_SECRET, cb_body)

                    bad_cb = orch.handle_power_callback(cb_body, "sha256=deadbeef")
                    self.assertFalse(bad_cb["accepted"])
                    self.assertEqual(bad_cb["http_status"], 401)

                    good_cb = orch.handle_power_callback(cb_body, cb_sig)
                    self.assertTrue(good_cb["accepted"])
                    self.assertEqual(good_cb["ords_approval_result"]["http_status"], 201)
                    self.assertEqual(good_cb["replay_summary"]["partition_mode"], PARTITION_HEALTHY)
                    self.assertEqual(orch.ords_client.pending_queue_count(), 0)
                    self.assertEqual(orch.apex_otel.pending_spool_count(), 0)
                    self.assertEqual(orch.power_sink.pending_spool_count(), 0)

                    # Duplicate nonce replay attack must return 409
                    replay_cb = orch.handle_power_callback(cb_body, cb_sig)
                    self.assertFalse(replay_cb["accepted"])
                    self.assertEqual(replay_cb["http_status"], 409)

                    summary = orch.health_and_trace_summary()
                    self.assertEqual(summary["partition_mode"], PARTITION_HEALTHY)
                    self.assertGreaterEqual(summary["recorded_span_count"], 12)
                    self.assertEqual(orch.ords_client.circuit_breaker.state, CB_CLOSED)
                finally:
                    orch.close()
        finally:
            harness.close()


if __name__ == "__main__":
    unittest.main()
