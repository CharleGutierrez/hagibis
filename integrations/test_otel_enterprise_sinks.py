#!/usr/bin/env python3
"""Zero-mock end-to-end tests for Python Enterprise OTel Sinks (Oracle APEX ORDS & Power Automate)."""

from __future__ import annotations

import json
import subprocess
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

from integrations.oracle_apex.apex_otel_streamer import (  # noqa: E402
    ApexOtelStreamer,
    ApexStreamerConfig,
    compute_dynamic_cadence,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.power_platform.power_automate_otel_sink import (  # noqa: E402
    CB_CLOSED,
    CB_OPEN,
    PowerAutomateConfig,
    PowerAutomateOtelSink,
    verify_hmac_sha256_signature,
)
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    HardwareCollectorConfig,
    HardwareTelemetrySample,
    OtelHardwareCollector,
    PsiPressureSample,
)

SHARED_SECRET = "test-enterprise-otel-hmac-secret-2026"
APEX_BEARER_TOKEN = "apex-ords-bearer-token-2026"


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class RecorderState:
    def __init__(self, secret: str, expected_bearer: Optional[str] = None) -> None:
        self.secret = secret
        self.expected_bearer = expected_bearer
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []

    def record(
        self, path: str, headers: Dict[str, str], raw_body: bytes, json_body: Any, hmac_ok: bool
    ) -> None:
        with self.lock:
            self.requests.append(
                {
                    "path": path,
                    "headers": {k.lower(): v for k, v in headers.items()},
                    "raw_body": raw_body,
                    "json_body": json_body,
                    "hmac_ok": hmac_ok,
                }
            )

    def by_path(self, path: str) -> List[Dict[str, Any]]:
        with self.lock:
            return [r for r in self.requests if r["path"] == path]


def make_receiver_server(
    state: RecorderState,
    port: int = 0,
    hgbd_ring_payload: Optional[Dict[str, Any]] = None,
    hgbd_canary_payload: Optional[Dict[str, Any]] = None,
) -> Tuple[ReusableThreadingHTTPServer, threading.Thread, int]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            if self.path == "/api/v1/telemetry/ring/metrics" and hgbd_ring_payload is not None:
                self._send_json(200, hgbd_ring_payload)
                return
            if self.path == "/api/v1/microvm/canary/status" and hgbd_canary_payload is not None:
                self._send_json(200, hgbd_canary_payload)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            hdrs = {k: v for k, v in self.headers.items()}
            sig = self.headers.get("X-Hagibis-Signature-256", "")
            hmac_ok = verify_hmac_sha256_signature(state.secret, raw_body, sig)
            if not hmac_ok:
                self._send_json(401, {"error": "invalid HMAC signature"})
                return
            if state.expected_bearer is not None:
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {state.expected_bearer}":
                    self._send_json(403, {"error": "missing or invalid bearer token"})
                    return
            decoded = json.loads(raw_body.decode("utf-8"))
            state.record(self.path, hdrs, raw_body, decoded, hmac_ok)
            code = 201 if self.path.startswith("/ords/") else 200
            self._send_json(code, {"status": "accepted", "path": self.path})

    srv = ReusableThreadingHTTPServer(("127.0.0.1", port), Handler)
    bound_port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, thread, bound_port


class TestOtelEnterpriseSinks(unittest.TestCase):
    def test_live_linux_hardware_otel_and_hgbd_collection(self) -> None:
        hgbd_state = RecorderState(SHARED_SECRET)
        ring_payload = {
            "mpmc_stats": {"pushed": 128, "popped": 124, "full_drops": 0, "depth": 4, "capacity": 1024},
            "shm_mojo_spsc": {"latency_us": 1.85, "processed_frames": 64, "executed_with_mojo": True},
        }
        canary_payload = {
            "status": "ROLLED_BACK",
            "active_sha256": "aaaa1111bbbb2222cccc3333dddd4444",
            "last_healthy_sha256": "aaaa1111bbbb2222cccc3333dddd4444",
            "failed_sha256": "ffff9999eeee8888dddd7777cccc6666",
            "deploy_count": 5,
            "rollback_count": 1,
            "last_rollback_reason": "kernel_boot_panic_timeout_3s",
            "last_boot_duration_ms": 2840,
        }
        hgbd_srv, _, hgbd_port = make_receiver_server(
            hgbd_state, hgbd_ring_payload=ring_payload, hgbd_canary_payload=canary_payload
        )
        try:
            collector = OtelHardwareCollector(
                HardwareCollectorConfig(hgbd_base_url=f"http://127.0.0.1:{hgbd_port}")
            )
            sample = collector.collect_hardware_sample(include_hgbd=True)
            self.assertGreater(sample.cpu_count, 0)
            self.assertGreater(sample.mem_total_mb, 0)
            self.assertGreaterEqual(sample.mem_used_pct, 0.0)
            self.assertLessEqual(sample.mem_used_pct, 100.0)
            self.assertIsNotNone(sample.hgbd_snapshot)
            assert sample.hgbd_snapshot is not None
            self.assertTrue(sample.hgbd_snapshot.available)
            self.assertEqual(sample.hgbd_snapshot.mpmc_depth, 4)
            self.assertAlmostEqual(sample.hgbd_snapshot.shm_zero_copy_latency_us, 1.85, places=2)
            self.assertEqual(sample.hgbd_snapshot.canary_rollback_count, 1)

            otlp_metrics = sample.to_otlp_resource_metrics()
            metric_names = {
                m["name"] for m in otlp_metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            }
            self.assertIn("system.memory.utilization_pct", metric_names)
            self.assertIn("system.load_average.1m", metric_names)
            self.assertIn("hagibis.ring.mpmc_depth", metric_names)

            health_ev = collector.build_node_health_event(sample)
            spans = health_ev.to_otlp_resource_spans()
            self.assertEqual(
                spans["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
                "hagibis.node_health",
            )
        finally:
            hgbd_srv.shutdown()
            hgbd_srv.server_close()

    def test_dynamic_batch_cadence_modulation(self) -> None:
        base_kwargs = dict(
            node_id="node-test",
            tenant_id="default",
            timestamp_iso="2026-12-05T00:00:00+00:00",
            timestamp_unix_ms=1,
            timestamp_unix_nano=1000,
            cpu_count=8,
            cpu_frequencies_mhz=[2400.0],
            cpu_avg_freq_mhz=2400.0,
            active_governor="powersave",
            thermal_available=True,
            thermal_zones=[],
            mem_total_mb=16384,
            mem_available_mb=12000,
            mem_used_mb=4384,
            mem_used_pct=26.7,
            load_5m=0.5,
            load_15m=0.4,
            running_threads=1,
            total_threads=100,
            psi_cpu=PsiPressureSample(available=True, some_avg10=1.0),
            is_thermal_throttled=False,
            is_memory_pressured=False,
            is_cpu_pressured=False,
        )
        idle_sample = HardwareTelemetrySample(
            cpu_pkg_temp_c=45.0,
            max_temp_c=46.0,
            load_1m=0.4,
            psi_memory=PsiPressureSample(available=True, some_avg10=0.1),
            **base_kwargs,
        )
        idle_policy = compute_dynamic_cadence(idle_sample, base_interval_ms=1500)
        self.assertEqual(idle_policy.mode, "healthy_idle")
        self.assertEqual(idle_policy.interval_ms, 6000)
        self.assertEqual(idle_policy.max_batch_size, 20)

        spike_sample = HardwareTelemetrySample(
            cpu_pkg_temp_c=81.5,
            max_temp_c=83.0,
            load_1m=7.5,
            psi_memory=PsiPressureSample(available=True, some_avg10=18.5),
            **base_kwargs,
        )
        spike_policy = compute_dynamic_cadence(spike_sample, base_interval_ms=1500)
        self.assertEqual(spike_policy.mode, "spike_burst")
        self.assertLessEqual(spike_policy.interval_ms, 500)
        self.assertEqual(spike_policy.max_batch_size, 2)

    def test_live_keepalive_streaming_and_hmac_verification(self) -> None:
        ords_state = RecorderState(SHARED_SECRET, expected_bearer=APEX_BEARER_TOKEN)
        power_state = RecorderState(SHARED_SECRET)
        ords_srv, _, ords_port = make_receiver_server(ords_state)
        power_srv, _, power_port = make_receiver_server(power_state)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                collector = OtelHardwareCollector()
                apex = ApexOtelStreamer(
                    ApexStreamerConfig(
                        base_url=f"http://127.0.0.1:{ords_port}",
                        bearer_token=APEX_BEARER_TOKEN,
                        hmac_secret=SHARED_SECRET,
                        spool_db_path=tmp / "apex.db",
                    )
                )
                power = PowerAutomateOtelSink(
                    PowerAutomateConfig(
                        webhook_url=f"http://127.0.0.1:{power_port}/power-automate/webhook",
                        hmac_secret=SHARED_SECRET,
                        spool_db_path=tmp / "power.db",
                    )
                )
                try:
                    hw_sample = collector.collect_hardware_sample(include_hgbd=False)
                    health_ev = collector.build_node_health_event(hw_sample)
                    canary_ev = collector.build_canary_rollback_event(
                        vm_id="fc-canary-01",
                        failed_sha256="bad000111222333444",
                        restored_sha256="good999888777666",
                        reason="wasmtime_trap_3s_window",
                        boot_duration_ms=2150.0,
                        rollback_count=1,
                        sample=hw_sample,
                    )
                    heal_ev = collector.build_autonomous_healing_event(
                        target_crate="hgb-core",
                        target_file="crates/hgb-core/src/lib.rs",
                        diagnostic_code="E0308",
                        patch_blake3="b3deadbeefcafe0123",
                        healing_duration_ms=142.5,
                        first_green=True,
                        sample=hw_sample,
                    )

                    res = apex.send_batch([health_ev, canary_ev, heal_ev])
                    self.assertEqual(res["delivered"], 3)
                    self.assertEqual(res["spooled"], 0)
                    self.assertGreaterEqual(apex.stats()["http_keepalive_reuses"], 2)

                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/metrics")), 1)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/canary-events")), 1)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/healing-events")), 1)
                    for req in ords_state.requests:
                        self.assertTrue(req["hmac_ok"])

                    for ev in (health_ev, canary_ev, heal_ev):
                        p_res = power.dispatch_event(ev)
                        self.assertTrue(p_res["delivered"])
                        self.assertFalse(p_res["spooled"])
                        self.assertEqual(p_res["circuit_state"], CB_CLOSED)

                    pa_reqs = power_state.by_path("/power-automate/webhook")
                    self.assertEqual(len(pa_reqs), 3)
                    for req in pa_reqs:
                        self.assertTrue(req["hmac_ok"])
                        card = req["json_body"]["adaptive_card"]
                        self.assertEqual(card["type"], "AdaptiveCard")
                        self.assertEqual(card["version"], "1.5")
                finally:
                    apex.close()
                    power.close()
        finally:
            ords_srv.shutdown()
            ords_srv.server_close()
            power_srv.shutdown()
            power_srv.server_close()

    def test_endpoint_outage_sqlite_spool_circuit_breaker_and_auto_replay(self) -> None:
        ords_state = RecorderState(SHARED_SECRET, expected_bearer=APEX_BEARER_TOKEN)
        power_state = RecorderState(SHARED_SECRET)
        ords_srv, _, ords_port = make_receiver_server(ords_state)
        power_srv, _, power_port = make_receiver_server(power_state)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            collector = OtelHardwareCollector()
            apex = ApexOtelStreamer(
                ApexStreamerConfig(
                    base_url=f"http://127.0.0.1:{ords_port}",
                    bearer_token=APEX_BEARER_TOKEN,
                    hmac_secret=SHARED_SECRET,
                    spool_db_path=tmp / "apex_outage.db",
                    timeout_secs=1.0,
                )
            )
            power = PowerAutomateOtelSink(
                PowerAutomateConfig(
                    webhook_url=f"http://127.0.0.1:{power_port}/power-automate/webhook",
                    hmac_secret=SHARED_SECRET,
                    spool_db_path=tmp / "power_outage.db",
                    timeout_secs=1.0,
                    failure_threshold=2,
                    recovery_timeout_secs=0.25,
                )
            )
            try:
                # Bring BOTH receivers down to simulate real TCP outage
                ords_srv.shutdown()
                ords_srv.server_close()
                power_srv.shutdown()
                power_srv.server_close()

                hw = collector.collect_hardware_sample(include_hgbd=False)
                ev1 = collector.build_node_health_event(hw)
                ev2 = collector.build_canary_rollback_event(
                    "fc-canary-02", "failhash123", "goodhash456", "panic_timeout", 2950.0, 2, hw
                )
                ev3 = collector.build_autonomous_healing_event(
                    "hgb-daemon", "src/lib.rs", "E0382", "b3patch789", 88.0, True, "intent-to-wit", hw
                )

                apex_outage = apex.send_batch([ev1, ev2, ev3])
                self.assertEqual(apex_outage["delivered"], 0)
                self.assertEqual(apex_outage["spooled"], 3)
                self.assertEqual(apex.pending_spool_count(), 3)

                r1 = power.dispatch_event(ev1)
                r2 = power.dispatch_event(ev2)
                r3 = power.dispatch_event(ev3)
                self.assertTrue(r1["spooled"] and r2["spooled"] and r3["spooled"])
                self.assertEqual(power.circuit_breaker.state, CB_OPEN)
                self.assertEqual(power.pending_spool_count(), 3)

                # Restart servers on the exact same ports
                ords_srv2, _, _ = make_receiver_server(ords_state, port=ords_port)
                power_srv2, _, _ = make_receiver_server(power_state, port=power_port)
                try:
                    time.sleep(0.35)
                    apex_replay = apex.flush_spool(max_items=50)
                    power_replay = power.flush_spool(max_items=50)

                    self.assertEqual(apex_replay["replayed"], 3)
                    self.assertEqual(apex_replay["failed"], 0)
                    self.assertEqual(apex.pending_spool_count(), 0)
                    self.assertEqual(apex.sent_spool_count(), 3)

                    self.assertEqual(power_replay["replayed"], 3)
                    self.assertEqual(power_replay["failed"], 0)
                    self.assertEqual(power_replay["circuit_state"], CB_CLOSED)
                    self.assertEqual(power.pending_spool_count(), 0)
                    self.assertEqual(power.sent_spool_count(), 3)

                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/metrics")), 1)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/canary-events")), 1)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/healing-events")), 1)
                    self.assertEqual(len(power_state.by_path("/power-automate/webhook")), 3)
                    self.assertTrue(all(r["hmac_ok"] for r in ords_state.requests))
                    self.assertTrue(all(r["hmac_ok"] for r in power_state.requests))
                finally:
                    ords_srv2.shutdown()
                    ords_srv2.server_close()
                    power_srv2.shutdown()
                    power_srv2.server_close()
            finally:
                apex.close()
                power.close()

    def test_unified_daemon_once_and_cli_execution(self) -> None:
        ords_state = RecorderState(SHARED_SECRET, expected_bearer=APEX_BEARER_TOKEN)
        power_state = RecorderState(SHARED_SECRET)
        hgbd_state = RecorderState(SHARED_SECRET)
        ords_srv, _, ords_port = make_receiver_server(ords_state)
        power_srv, _, power_port = make_receiver_server(power_state)
        hgbd_srv, _, hgbd_port = make_receiver_server(
            hgbd_state,
            hgbd_ring_payload={"mpmc_stats": {"depth": 2, "pushed": 10, "popped": 8, "full_drops": 0}},
            hgbd_canary_payload={
                "status": "ROLLED_BACK",
                "active_sha256": "good111",
                "last_healthy_sha256": "good111",
                "failed_sha256": "bad999",
                "rollback_count": 1,
                "last_rollback_reason": "canary_healthcheck_failed",
                "last_boot_duration_ms": 1900,
            },
        )
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                daemon = OtelSinkDaemon(
                    OtelSinkDaemonConfig(
                        apex_url=f"http://127.0.0.1:{ords_port}",
                        apex_token=APEX_BEARER_TOKEN,
                        power_webhook_url=f"http://127.0.0.1:{power_port}/power-automate/webhook",
                        hmac_secret=SHARED_SECRET,
                        hgbd_url=f"http://127.0.0.1:{hgbd_port}",
                        spool_dir=tmp / "daemon_spool",
                        temp_threshold_c=0.0,  # Force threshold alert on any real positive CPU temp
                    )
                )
                try:
                    rep = daemon.run_once(flush_batch=True, replay_spool=True)
                    self.assertGreater(rep["apex_result"]["delivered"], 0)
                    self.assertIsNotNone(rep["power_canary_alert"])
                    self.assertTrue(rep["power_canary_alert"]["delivered"])
                finally:
                    daemon.close()

                # Also exercise CLI entrypoint `--once --json-status`
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(_REPO_ROOT / "integrations" / "otel_sink_daemon.py"),
                        "--apex-url",
                        f"http://127.0.0.1:{ords_port}",
                        "--apex-token",
                        APEX_BEARER_TOKEN,
                        "--power-webhook-url",
                        f"http://127.0.0.1:{power_port}/power-automate/webhook",
                        "--hmac-secret",
                        SHARED_SECRET,
                        "--hgbd-url",
                        f"http://127.0.0.1:{hgbd_port}",
                        "--spool-dir",
                        str(tmp / "cli_spool"),
                        "--once",
                        "--json-status",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                cli_out = json.loads(proc.stdout)
                self.assertGreaterEqual(cli_out["apex_result"]["delivered"], 2)
                self.assertGreaterEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/metrics")), 2)
                self.assertGreaterEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/canary-events")), 2)
        finally:
            ords_srv.shutdown()
            ords_srv.server_close()
            power_srv.shutdown()
            power_srv.server_close()
            hgbd_srv.shutdown()
            hgbd_srv.server_close()

    def test_v2_async_export_queue_and_nonblocking_collector(self) -> None:
        ords_state = RecorderState(SHARED_SECRET, expected_bearer=APEX_BEARER_TOKEN)
        ords_srv, _, ords_port = make_receiver_server(ords_state)
        collector = OtelHardwareCollector(HardwareCollectorConfig(sample_cache_ttl_ms=500.0))
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                jsonl_path = tmp / "async_otel.jsonl"
                s1 = collector.collect_hardware_sample_nonblocking(include_hgbd=False)
                s2 = collector.collect_hardware_sample_nonblocking(include_hgbd=False)
                self.assertEqual(s1.timestamp_unix_nano, s2.timestamp_unix_nano)

                daemon = OtelSinkDaemon(
                    OtelSinkDaemonConfig(
                        apex_url=f"http://127.0.0.1:{ords_port}",
                        apex_token=APEX_BEARER_TOKEN,
                        hmac_secret=SHARED_SECRET,
                        spool_dir=tmp / "async_spool",
                        jsonl_sink=jsonl_path,
                        async_export=True,
                        hardware_cache_ttl_ms=500.0,
                    )
                )
                try:
                    t0 = time.monotonic()
                    res = daemon.emit_oss_office_span(
                        software="libreoffice",
                        category="headless_cli_uno",
                        operation="async_probe",
                        document_id="doc-async-v2",
                        duration_ms=1.2,
                    )
                    ev = daemon.collector.build_node_health_event(sample=s1)
                    self.assertTrue(daemon.enqueue_event(ev, write_jsonl=True))
                    elapsed_ms = (time.monotonic() - t0) * 1000.0
                    self.assertLess(elapsed_ms, 500.0)
                    self.assertTrue(res["queued_async"])
                    remaining = daemon.flush_async(timeout_secs=3.0)
                    self.assertEqual(remaining, 0)
                    stats = daemon.async_stats()
                    self.assertEqual(stats["enqueued"], 2)
                    self.assertEqual(stats["exported"], 2)
                    self.assertEqual(stats["dropped"], 0)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/oss-office-events")), 1)
                    self.assertEqual(len(ords_state.by_path("/ords/hagibis/v1/otel/metrics")), 1)
                    self.assertEqual(len(jsonl_path.read_text(encoding="utf-8").splitlines()), 1)
                finally:
                    daemon.close()
        finally:
            ords_srv.shutdown()
            ords_srv.server_close()

    def test_v2_inference_percentiles_and_token_throughput_telemetry(self) -> None:
        collector = OtelHardwareCollector(HardwareCollectorConfig(sample_cache_ttl_ms=0.0))
        for lat_ms, toks in ((1.2, 32), (2.4, 64), (3.1, 48), (4.8, 96), (9.5, 128)):
            collector.record_inference_latency(lat_ms, tokens_generated=toks)
        sample = collector.collect_hardware_sample(include_hgbd=False, max_cache_age_ms=0.0)
        self.assertEqual(sample.inference_sample_count, 5)
        self.assertEqual(sample.inference_total_tokens, 368)
        self.assertGreater(sample.inference_p50_ms, 0.0)
        self.assertGreaterEqual(sample.inference_p95_ms, sample.inference_p50_ms)
        self.assertGreaterEqual(sample.inference_p99_ms, sample.inference_p95_ms)
        self.assertGreater(sample.inference_tokens_per_sec, 100.0)

        otlp = sample.to_otlp_resource_metrics()
        metric_names = {m["name"] for m in otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]}
        self.assertIn("hagibis.inference.latency.p99_ms", metric_names)
        self.assertIn("hagibis.inference.tokens_per_sec", metric_names)
        self.assertIn("hagibis.inference.tokens_total", metric_names)

        fb = collector.evaluate_cognitive_governor_feedback(sample)
        self.assertIn("action", fb)
        self.assertAlmostEqual(fb["npu_weight"] + fb["igpu_weight"] + fb["cpu_weight"], 1.0, places=5)
        self.assertEqual(fb["observed"]["inference_p99_ms"], sample.inference_p99_ms)

    def test_v2_ai_ttft_power_draw_and_model_cache_otel_exporter(self) -> None:
        ords_state = RecorderState(SHARED_SECRET, expected_bearer=APEX_BEARER_TOKEN)
        ords_srv, _, ords_port = make_receiver_server(ords_state)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                hwmon_dir = tmp / "hwmon" / "hwmon0"
                drm_dir = tmp / "drm" / "card0" / "device" / "hwmon" / "hwmon1"
                accel_dir = tmp / "accel" / "accel0"
                hwmon_dir.mkdir(parents=True)
                drm_dir.mkdir(parents=True)
                accel_dir.mkdir(parents=True)
                (hwmon_dir / "name").write_text("coretemp\n", encoding="utf-8")
                (hwmon_dir / "power1_input").write_text("14500000\n", encoding="utf-8")  # 14.5W CPU
                (drm_dir / "name").write_text("i915\n", encoding="utf-8")
                (drm_dir / "power1_average").write_text("8250000\n", encoding="utf-8")  # 8.25W GPU
                (accel_dir / "name").write_text("intel_vpu\n", encoding="utf-8")
                (accel_dir / "power1_input").write_text("4100000\n", encoding="utf-8")  # 4.1W NPU

                jsonl_path = tmp / "ai_otel.jsonl"
                daemon = OtelSinkDaemon(
                    OtelSinkDaemonConfig(
                        apex_url=f"http://127.0.0.1:{ords_port}",
                        apex_token=APEX_BEARER_TOKEN,
                        hmac_secret=SHARED_SECRET,
                        spool_dir=tmp / "spool",
                        jsonl_sink=jsonl_path,
                    )
                )
                try:
                    daemon.collector.config.hwmon_sysfs_base = tmp / "hwmon"
                    daemon.collector.config.drm_sysfs_base = tmp / "drm"
                    daemon.collector.config.accel_sysfs_base = tmp / "accel"

                    res1 = daemon.emit_ai_inference_span(
                        model_id="qwen2.5-coder-q4_k_m",
                        backend="npu_ivpu",
                        ttft_ms=6.5,
                        total_latency_ms=42.0,
                        tokens_generated=64,
                        cache_hit=False,
                        swap_occurred=True,
                        active_models=1,
                        resident_mb=1024.0,
                    )
                    res2 = daemon.emit_ai_inference_span(
                        model_id="qwen2.5-coder-q4_k_m",
                        backend="npu_ivpu",
                        ttft_ms=3.2,
                        total_latency_ms=28.0,
                        tokens_generated=96,
                        cache_hit=True,
                        swap_occurred=False,
                        active_models=1,
                        resident_mb=1024.0,
                    )
                    self.assertTrue(res1["apex_result"]["delivered"] == 1)
                    self.assertTrue(res2["apex_result"]["delivered"] == 1)
                    reqs = ords_state.by_path("/ords/hagibis/v1/otel/ai-inference-events")
                    self.assertEqual(len(reqs), 2)

                    latest_hw = res2["event"]["hardware_sample"]
                    self.assertAlmostEqual(latest_hw["ai_cpu_power_w"], 14.5, places=2)
                    self.assertAlmostEqual(latest_hw["ai_gpu_power_w"], 8.25, places=2)
                    self.assertAlmostEqual(latest_hw["ai_npu_power_w"], 4.1, places=2)
                    self.assertAlmostEqual(latest_hw["ai_total_power_w"], 26.85, places=2)
                    self.assertAlmostEqual(latest_hw["model_cache_hit_ratio"], 0.5, places=2)
                    self.assertEqual(latest_hw["model_cache_hits"], 1)
                    self.assertEqual(latest_hw["model_cache_misses"], 1)
                    self.assertEqual(latest_hw["model_cache_swaps"], 1)

                    otlp_metrics = reqs[-1]["json_body"]["items"][0]["otlp_resource_metrics"]
                    names = {
                        m["name"]: m["gauge"]["dataPoints"][0]["asDouble"]
                        for m in otlp_metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
                    }
                    self.assertIn("hagibis.ai.ttft.p99_ms", names)
                    self.assertIn("hagibis.ai.tokens_per_sec", names)
                    self.assertAlmostEqual(names["hagibis.ai.power.npu_w"], 4.1, places=2)
                    self.assertAlmostEqual(names["hagibis.ai.model_cache.hit_ratio"], 0.5, places=2)
                finally:
                    daemon.close()
        finally:
            ords_srv.shutdown()
            ords_srv.server_close()


if __name__ == "__main__":
    unittest.main()
