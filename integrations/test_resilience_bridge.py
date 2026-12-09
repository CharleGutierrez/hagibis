#!/usr/bin/env python3
"""Unit & loopback HTTP keep-alive tests for `integrations/resilience.py` and Mojo power-apex FFI."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.resilience import (  # noqa: E402
    CB_CLOSED,
    CB_HALF_OPEN,
    CB_OPEN,
    CircuitBreaker,
    KeepAliveHttpPool,
    MojoPowerApexKernelBridge,
    PARTITION_HEALTHY,
    PARTITION_ISOLATED,
    RetryPolicy,
    compute_hmac_sha256_signature,
    derive_child_trace_context,
    verify_hmac_sha256_signature,
)


class _KeepAliveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        payload = json.dumps({"echo_len": len(body), "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(payload)


class TestResilienceBridge(unittest.TestCase):
    def test_circuit_breaker_lifecycle(self) -> None:
        fake_now = [100.0]
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout_secs=5.0, clock=lambda: fake_now[0])
        ok, state = cb.allow_request()
        self.assertTrue(ok)
        self.assertEqual(state, CB_CLOSED)

        cb.record_failure("timeout-1")
        self.assertEqual(cb.state, CB_CLOSED)
        cb.record_failure("timeout-2")
        self.assertEqual(cb.state, CB_OPEN)
        ok, state = cb.allow_request()
        self.assertFalse(ok)
        self.assertEqual(state, CB_OPEN)

        fake_now[0] += 6.0
        ok, state = cb.allow_request()
        self.assertTrue(ok)
        self.assertEqual(state, CB_HALF_OPEN)
        cb.record_success()
        self.assertEqual(cb.state, CB_CLOSED)

    def test_hmac_and_w3c_traceparent_and_mojo_kernel(self) -> None:
        secret = "hagibis-v2-resilience-secret"
        raw = b'{"event":"test"}'
        sig = compute_hmac_sha256_signature(secret, raw)
        self.assertTrue(verify_hmac_sha256_signature(secret, raw, sig))
        self.assertFalse(verify_hmac_sha256_signature(secret, raw + b"x", sig))

        parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        tp, tid, sid, psid = derive_child_trace_context(parent)
        self.assertEqual(tid, "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertEqual(psid, "00f067aa0ba902b7")
        self.assertTrue(tp.endswith(f"-{sid}-01"))

        bridge = MojoPowerApexKernelBridge()
        self.assertTrue(bridge.is_accelerated)
        stats = bridge.batch_latency_stats([1.0, 2.0, 3.0, 4.0, 10.0])
        self.assertTrue(stats["accelerated"])
        self.assertGreaterEqual(stats["p95_ms"], stats["mean_ms"])
        self.assertEqual(bridge.partition_mode(0.0, 0.0, 52.0, 40.0), PARTITION_HEALTHY)
        self.assertEqual(bridge.partition_mode(0.0, 0.0, 90.0, 40.0), PARTITION_ISOLATED)

        policy = RetryPolicy(max_attempts=3, base_delay_ms=25.0, max_delay_ms=1000.0)
        self.assertGreater(policy.delay_secs_for_attempt(2, kernel=bridge), 0.0)

    def test_keepalive_http_pool_reuse(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        pool = KeepAliveHttpPool("http", "127.0.0.1", srv.server_address[1])
        try:
            st1, body1 = pool.post_json("/v2/ping", b"{}", {"Content-Type": "application/json"})
            st2, body2 = pool.post_json("/v2/ping", b"{\"ok\":true}", {"Content-Type": "application/json"})
            self.assertEqual((st1, st2), (200, 200))
            self.assertEqual(json.loads(body1)["path"], "/v2/ping")
            self.assertEqual(json.loads(body2)["echo_len"], 11)
            self.assertEqual(pool.connections_opened, 1)
            self.assertGreaterEqual(pool.keepalive_reuses, 1)
        finally:
            pool.close()
            srv.shutdown()
            srv.server_close()

    def test_shadow_chaos_resilience_self_patching(self) -> None:
        import tempfile
        from docs.masterclass.ch8_chaos_injector import ShadowResilienceDaemon

        with tempfile.TemporaryDirectory() as tmpdir:
            policy_file = Path(tmpdir) / "resilience_policy.json"
            daemon = ShadowResilienceDaemon(workspace_root=_REPO_ROOT, policy_path=policy_file)
            reports = daemon.run_daemon(max_cycles=2, interval_secs=0.01)
            self.assertEqual(len(reports), 2)
            self.assertTrue(reports[-1]["healthy"])
            self.assertTrue(reports[-1]["resilience_policy_self_patched"])
            self.assertEqual(reports[-1]["patch_generation"], 3)
            self.assertEqual(reports[-1]["injection_vectors_blocked"], 3)
            self.assertTrue(policy_file.is_file())


if __name__ == "__main__":
    unittest.main()
