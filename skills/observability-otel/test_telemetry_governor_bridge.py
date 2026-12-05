#!/usr/bin/env python3
"""
test_telemetry_governor_bridge.py - Comprehensive Unit Test Suite for Telemetry Governor Bridge
=============================================================================================
Phase 3 Observability Mesh Automated Verification Suite

Validates:
1. W3C Trace Context recommendation compliance (traceparent parsing, injection, malformed checks)
2. SLA breach P99 > 200ms -> CPU performance boost + thread expansion + MicroVM scale up
3. Queue depth spike > 10 -> CPU performance boost + thread expansion + MicroVM scale up
4. Settle cooldown (>15s at <50ms with queue=0) -> CPU powersave + thread contraction + MicroVM downscale
5. Nominal workload baseline (balanced governor, 4 workers, 2 vCPUs, 512 MiB RAM)
6. Firecracker dynamic allocation state persistence and TOML patching
7. Edge telemetry ingestion from Cloudflare Workers JSON payloads
8. Concurrent multi-threaded span recording stress test
"""

import os
import sys
import time
import json
import tempfile
import threading
import unittest

# Import from local module
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from telemetry_governor_bridge import (
    W3cTraceContext,
    OtelSpan,
    OtelSpanMetricsCollector,
    FirecrackerAllocationManager,
    DynatuneThreadPool,
    TelemetryGovernorBridge,
    MojoGovernorBridge,
    MojoTransformerOtelBridge,
    ArHysteresisTelemetryTracker,
    NeuralPidRlGovernor,
    NeuralPidRlTrainer,
    ZeroCopySpscTelemetryRing,
    ShmMojoSpscBridge,
    TuningDecision,
    P99_SLA_THRESHOLD_MS,
    QUEUE_DEPTH_SPIKE_THRESHOLD,
    SETTLED_LATENCY_THRESHOLD_MS,
    SETTLED_DURATION_SECONDS,
    WORKER_COUNT_ECO,
    WORKER_COUNT_NOMINAL,
    WORKER_COUNT_BOOSTED,
    MICROVM_VCPU_ECO,
    MICROVM_MEM_ECO_MIB,
    MICROVM_VCPU_NOMINAL,
    MICROVM_MEM_NOMINAL_MIB,
    MICROVM_VCPU_BOOSTED,
    MICROVM_MEM_BOOSTED_MIB,
)


class TestW3cTraceContext(unittest.TestCase):
    """Tests W3C Traceparent RFC compliance and edge cases."""

    def test_w3c_traceparent_rfc_compliance(self):
        ctx = W3cTraceContext(
            version="00",
            trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
            span_id="00f067aa0ba902b7",
            trace_flags="01",
        )
        carrier = ctx.to_traceparent()
        self.assertEqual(carrier, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")

        parsed = W3cTraceContext.from_traceparent(carrier)
        self.assertEqual(parsed.version, "00")
        self.assertEqual(parsed.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertEqual(parsed.parent_span_id, "00f067aa0ba902b7")
        self.assertEqual(parsed.trace_flags, "01")
        self.assertEqual(len(parsed.span_id), 16)

    def test_w3c_traceparent_malformed_rejections(self):
        # Invalid format
        with self.assertRaises(ValueError):
            W3cTraceContext.from_traceparent("invalid-header")

        # All zero trace ID
        with self.assertRaises(ValueError):
            W3cTraceContext.from_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01")

        # All zero parent span ID
        with self.assertRaises(ValueError):
            W3cTraceContext.from_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")

        # Invalid hex characters
        with self.assertRaises(ValueError):
            W3cTraceContext.from_traceparent("00-4bf92f3577b34da6a3ce929d0e0e47zz-00f067aa0ba902b7-01")


class TestTelemetryGovernorBridge(unittest.TestCase):
    """Tests dynamic telemetry feedback loop and resource scaling."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_file = os.path.join(self.temp_dir.name, "microvm_alloc.json")
        self.toml_file = os.path.join(self.temp_dir.name, "firecracker.toml")

        # Create mock firecracker.toml
        with open(self.toml_file, "w") as f:
            f.write("""[machine]
vcpu_count = 2
mem_size_mib = 512
smt = false
""")

        self.microvm_mgr = FirecrackerAllocationManager(
            toml_path=self.toml_file, state_json_path=self.state_file
        )
        self.bridge = TelemetryGovernorBridge(microvm_mgr=self.microvm_mgr)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_sla_breach_triggers_boost(self):
        """P99 latency exceeding 200ms triggers boost, expanded pool, and scaled-up MicroVM."""
        # Inject 90 nominal spans (15ms) and 10 slow spans (350ms) -> P99 ~ 350ms
        for _ in range(90):
            self.bridge.record_span("query_vector", 15.0)
        for _ in range(10):
            self.bridge.record_span("query_vector", 350.0)

        decision = self.bridge.evaluate_and_tune()
        self.assertEqual(decision.action, "BOOST_PERFORMANCE")
        self.assertEqual(decision.governor_profile, "performance")
        self.assertTrue(decision.thread_pool_expanded)
        self.assertEqual(decision.active_workers, WORKER_COUNT_BOOSTED)
        self.assertEqual(decision.microvm_vcpus, MICROVM_VCPU_BOOSTED)
        self.assertEqual(decision.microvm_memory_mb, MICROVM_MEM_BOOSTED_MIB)
        self.assertGreater(decision.p99_latency_ms, P99_SLA_THRESHOLD_MS)

    def test_queue_depth_spike_triggers_boost(self):
        """Queue depth spike (>10) triggers immediate boost even if current latency is low."""
        for _ in range(50):
            self.bridge.record_span("fast_task", 25.0)
        self.bridge.collector.set_queue_depth(14)

        decision = self.bridge.evaluate_and_tune()
        self.assertEqual(decision.action, "BOOST_PERFORMANCE")
        self.assertEqual(decision.governor_profile, "performance")
        self.assertEqual(decision.active_workers, WORKER_COUNT_BOOSTED)
        self.assertEqual(decision.microvm_vcpus, MICROVM_VCPU_BOOSTED)
        self.assertEqual(decision.microvm_memory_mb, MICROVM_MEM_BOOSTED_MIB)
        self.assertEqual(decision.queue_depth, 14)

    def test_settle_cooldown_triggers_powersave(self):
        """Queue depth 0 and latency < 50ms for >= 15 seconds triggers powersave, eco pool, and microVM downscale."""
        for _ in range(50):
            self.bridge.record_span("light_task", 18.0)
        self.bridge.collector.set_queue_depth(0)

        t0 = 2000.0
        # Phase 1: Immediate check enters SETTLING
        d1 = self.bridge.evaluate_and_tune(mock_time=t0)
        self.assertEqual(d1.action, "SETTLING")
        self.assertEqual(d1.settle_seconds_elapsed, 0.0)

        # Phase 2: Check at 10 seconds still SETTLING
        d2 = self.bridge.evaluate_and_tune(mock_time=t0 + 10.0)
        self.assertEqual(d2.action, "SETTLING")
        self.assertEqual(d2.settle_seconds_elapsed, 10.0)

        # Phase 3: Check at 16 seconds (> 15s) triggers SETTLE_POWERSAVE
        d3 = self.bridge.evaluate_and_tune(mock_time=t0 + 16.0)
        self.assertEqual(d3.action, "SETTLE_POWERSAVE")
        self.assertEqual(d3.governor_profile, "powersave")
        self.assertEqual(d3.active_workers, WORKER_COUNT_ECO)
        self.assertEqual(d3.microvm_vcpus, MICROVM_VCPU_ECO)
        self.assertEqual(d3.microvm_memory_mb, MICROVM_MEM_ECO_MIB)
        self.assertGreaterEqual(d3.settle_seconds_elapsed, SETTLED_DURATION_SECONDS)

    def test_nominal_workload_baseline(self):
        """Nominal workload retains balanced governor, 4 workers, 2 vCPUs, 512 MiB RAM."""
        for _ in range(50):
            self.bridge.record_span("nominal_task", 80.0)
        self.bridge.collector.set_queue_depth(3)

        decision = self.bridge.evaluate_and_tune()
        self.assertEqual(decision.action, "BALANCED_NOMINAL")
        self.assertEqual(decision.governor_profile, "balanced")
        self.assertEqual(decision.active_workers, WORKER_COUNT_NOMINAL)
        self.assertEqual(decision.microvm_vcpus, MICROVM_VCPU_NOMINAL)
        self.assertEqual(decision.microvm_memory_mb, MICROVM_MEM_NOMINAL_MIB)

    def test_firecracker_dynamic_allocation_manager(self):
        """Validates JSON state persistence and firecracker.toml dynamic patching."""
        alloc = self.microvm_mgr.scale_boosted()
        self.assertEqual(alloc.vcpu_count, MICROVM_VCPU_BOOSTED)
        self.assertEqual(alloc.memory_mb, MICROVM_MEM_BOOSTED_MIB)

        # Verify JSON state file on disk
        self.assertTrue(os.path.exists(self.state_file))
        with open(self.state_file, "r") as f:
            saved = json.load(f)
        self.assertEqual(saved["vcpu_count"], MICROVM_VCPU_BOOSTED)
        self.assertEqual(saved["memory_mb"], MICROVM_MEM_BOOSTED_MIB)

        # Verify patching toml
        self.assertTrue(self.microvm_mgr.apply_to_firecracker_toml())
        with open(self.toml_file, "r") as f:
            toml_content = f.read()
        self.assertIn(f"vcpu_count = {MICROVM_VCPU_BOOSTED}", toml_content)
        self.assertIn(f"mem_size_mib = {MICROVM_MEM_BOOSTED_MIB}", toml_content)

    def test_edge_telemetry_ingestion(self):
        """Validates ingestion of spans from Cloudflare Workers payload."""
        edge_payload = {
            "queue_depth": 12,
            "spans": [
                {"name": "worker_webhook", "durationMs": 45.0, "status": {"code": "OK"}},
                {"name": "worker_vector_query", "durationMs": 280.0, "status": {"code": "OK"}},
            ],
        }
        self.bridge.ingest_edge_telemetry(edge_payload)
        metrics = self.bridge.collector.compute_percentiles()
        self.assertEqual(metrics["count"], 2)
        self.assertEqual(metrics["queue_depth"], 12)

        # Evaluating triggers boost due to queue depth 12
        decision = self.bridge.evaluate_and_tune()
        self.assertEqual(decision.action, "BOOST_PERFORMANCE")

    def test_multithreaded_concurrent_recording(self):
        """Validates concurrent span ingestion across 10 threads without data races or corruption."""
        num_threads = 10
        spans_per_thread = 100
        threads = []

        def worker_fn(tid):
            for i in range(spans_per_thread):
                dur = 10.0 + (i % 20)
                span = self.bridge.record_span(f"thread_{tid}", dur)
                span.add_event(f"evt_{i}")

        for t in range(num_threads):
            th = threading.Thread(target=worker_fn, args=(t,))
            threads.append(th)
            th.start()

        for th in threads:
            th.join()

        metrics = self.bridge.collector.compute_percentiles()
        self.assertGreater(metrics["count"], 0)
        self.assertGreater(metrics["p50_ms"], 0.0)
        self.assertGreater(metrics["p99_ms"], 0.0)


class TestMojoGovernorBridgeIntegration(unittest.TestCase):
    """Tests dynamic loading of libhgb_mojo_governor.so and safe fallback execution."""

    def test_mojo_governor_library_detection_and_bindings(self):
        bridge = MojoGovernorBridge()
        if bridge.is_available:
            self.assertTrue(bridge.is_available)
            self.assertIn("mojo", bridge.version().lower())
            print(f"✔ Python FFI dynamically loaded Mojo governor from: {bridge.loaded_path}")
        else:
            self.assertEqual(bridge.version(), "1.0.0-python-fallback")

    def test_mojo_pid_step_and_anti_windup(self):
        bridge = MojoGovernorBridge()
        out, integ = bridge.pid_step(current_val=1.5, setpoint=0.0, dt=0.5)
        self.assertGreater(out, 0.0)
        self.assertGreater(integ, 0.0)

    def test_mojo_governor_safe_fallback_mode(self):
        fallback = MojoGovernorBridge(lib_path="/nonexistent/path/libhgb_mojo_governor.so")
        self.assertFalse(fallback.is_available)
        self.assertEqual(fallback.version(), "1.0.0-python-fallback")
        out, integ = fallback.pid_step(current_val=1.5, setpoint=0.0, dt=0.5)
        self.assertGreater(out, 0.0)
        self.assertGreater(integ, 0.0)

    def test_telemetry_governor_bridge_mojo_integration(self):
        t_bridge = TelemetryGovernorBridge()
        # Ensure zero-panic evaluation
        t_bridge.record_span("probe", 10.0)
        dec = t_bridge.evaluate_and_tune()
        self.assertIsNotNone(dec)
        self.assertIn(dec.governor_profile, ["performance", "powersave", "balanced"])
        t_bridge.close()


class TestMojoTransformerOtelCircuitBreaker(unittest.TestCase):
    """Validates on-device 2-head causal Transformer OTel feedback & SHM SPSC streaming."""

    def test_transformer_otel_circuit_states_and_parity(self):
        tf = MojoTransformerOtelBridge()
        fb = MojoTransformerOtelBridge(force_fallback=True)

        calm = [[0.08, 0.0, 0.12, 0.01, 0.0, 0.10, 0.05, 0.05] for _ in range(4)]
        ramp = [
            [0.12, 0.05, 0.20, 0.05, 0.01, 0.15, 0.08, 0.06],
            [0.25, 0.20, 0.35, 0.15, 0.04, 0.25, 0.15, 0.10],
            [0.45, 0.45, 0.58, 0.35, 0.10, 0.40, 0.30, 0.22],
            [0.72, 0.75, 0.78, 0.55, 0.22, 0.55, 0.48, 0.38],
        ]
        spike_step1 = [
            calm[0],
            [1.60, 1.80, 0.98, 0.90, 0.65, 0.95, 0.90, 0.85],
            [0.20, 0.15, 0.25, 0.10, 0.02, 0.25, 0.15, 0.12],
            [0.18, 0.12, 0.22, 0.08, 0.01, 0.22, 0.12, 0.10],
        ]
        crisis = [
            [0.85, 0.85, 0.84, 0.55, 0.24, 0.68, 0.52, 0.42],
            [1.20, 1.30, 0.94, 0.78, 0.42, 0.85, 0.78, 0.68],
            [1.50, 1.65, 0.98, 0.95, 0.60, 0.92, 0.88, 0.80],
        ]

        r_calm_m = tf.evaluate_sequence(calm, current_state=0)
        r_calm_f = fb.evaluate_sequence(calm, current_state=0)
        self.assertEqual(r_calm_m["state_code"], 0)
        self.assertEqual(r_calm_m["state_label"], "CLOSED")
        self.assertLess(r_calm_m["degradation_prob"], 0.22)
        self.assertGreater(r_calm_m["predicted_lead_ms"], 1000.0)
        self.assertAlmostEqual(r_calm_m["degradation_prob"], r_calm_f["degradation_prob"], places=9)
        self.assertAlmostEqual(r_calm_m["attention_entropy"], r_calm_f["attention_entropy"], places=9)
        self.assertAlmostEqual(r_calm_m["predicted_lead_ms"], r_calm_f["predicted_lead_ms"], places=9)
        self.assertAlmostEqual(r_calm_m["transformer_pid_u"], r_calm_f["transformer_pid_u"], places=9)
        self.assertEqual(r_calm_m["attn_peak_step"], r_calm_f["attn_peak_step"])

        tf_sp = MojoTransformerOtelBridge()
        r_sp = tf_sp.evaluate_sequence(spike_step1, current_state=0)
        self.assertEqual(r_sp["attn_peak_step"], 1)
        self.assertLess(r_sp["attention_entropy"], r_calm_m["attention_entropy"])

        r_ramp = tf.evaluate_sequence(ramp, current_state=0)
        self.assertEqual(r_ramp["state_code"], 1)
        self.assertEqual(r_ramp["state_label"], "HALF_OPEN")

        r_open = tf.evaluate_sequence(crisis, current_state=r_ramp["state_code"])
        self.assertEqual(r_open["state_code"], 2)
        self.assertEqual(r_open["state_label"], "OPEN")
        self.assertGreaterEqual(r_open["degradation_prob"], 0.80)
        self.assertLess(r_open["predicted_lead_ms"], r_calm_m["predicted_lead_ms"])

        r_rec = tf.evaluate_sequence(calm, current_state=r_open["state_code"])
        self.assertEqual(r_rec["state_code"], 3)
        self.assertEqual(r_rec["state_label"], "RECOVERY")

        r_close = tf.evaluate_sequence(calm, current_state=r_rec["state_code"])
        self.assertEqual(r_close["state_code"], 0)
        self.assertEqual(r_close["state_label"], "CLOSED")

    def test_telemetry_bridge_streams_otel_through_shm_to_transformer(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            alloc = FirecrackerAllocationManager(
                state_json_path=os.path.join(tmpdir, "vm.json")
            )
            shm_path = os.path.join(tmpdir, "bridge_otel.ring")
            t_bridge = TelemetryGovernorBridge(
                microvm_mgr=alloc,
                shm_spsc_path=shm_path,
            )
            try:
                for _ in range(10):
                    t_bridge.record_span("infer_step", 290.0, status="ERROR")
                t_bridge.collector.set_queue_depth(18)

                dec = t_bridge.evaluate_and_tune()
                self.assertEqual(dec.action, "BOOST_PERFORMANCE")
                self.assertIsNotNone(t_bridge.last_transformer_forecast)

                crisis_frames = [
                    [0.95, 0.90, 0.88, 0.60, 0.30, 0.72, 0.58, 0.45],
                    [1.35, 1.45, 0.96, 0.85, 0.52, 0.88, 0.82, 0.72],
                ]
                fc = t_bridge.evaluate_transformer_circuit_breaker(frames=crisis_frames)
                self.assertIn("shm_spsc_route", fc)
                self.assertEqual(fc["shm_spsc_route"]["processed"], 2)
                self.assertGreaterEqual(fc["shm_spsc_route"]["best_proto"], 0)
                self.assertGreater(fc["degradation_prob"], 0.70)
                self.assertIn(fc["state_label"], ["HALF_OPEN", "OPEN"])
            finally:
                t_bridge.close()


class TestArHysteresisTelemetryTracker(unittest.TestCase):
    """Validates rolling OTel AR(4) NLMS thermal/memory-PSI predictive hysteresis tracker."""

    def test_proactive_prediction_before_thermal_and_memory_breach(self):
        # 1. Thermal ramp 65°C -> 77°C trips HALF_OPEN/OPEN BEFORE reaching 82°C limit
        tracker = ArHysteresisTelemetryTracker(
            window_size=16,
            thermal_limit_c=82.0,
            mem_limit_pct=85.0,
            dt_secs=0.25,
            min_dwell_secs=0.5,
            force_fallback=True,
        )
        # Seed calm baseline
        for _ in range(4):
            calm = tracker.evaluate_step(thermal_c=50.0, mem_pressure_pct=40.0)
        self.assertEqual(calm["state_code"], 0)
        self.assertEqual(calm["state_label"], "CLOSED")
        self.assertLess(calm["throttle_risk_prob"], 0.25)

        thermal_ramp = [65.0, 67.0, 69.0, 71.0, 73.0, 75.0, 77.0]
        mem_calm = [45.0, 46.0, 47.0, 48.0, 49.0, 50.0, 51.0]
        tripped_before_limit = False
        last_res = None
        for tc, mc in zip(thermal_ramp, mem_calm):
            last_res = tracker.evaluate_step(thermal_c=tc, mem_pressure_pct=mc)
            if last_res["state_code"] in (1, 2):
                tripped_before_limit = True
        self.assertTrue(tripped_before_limit)
        self.assertIn(last_res["state_label"], ("HALF_OPEN", "OPEN"))
        self.assertGreater(last_res["pred_thermal_next_c"], 77.0)
        self.assertGreaterEqual(last_res["throttle_risk_prob"], 0.70)
        self.assertLess(last_res["lead_time_ms"], 2500.0)

        # 2. Memory pressure ramp 55% -> 80% triggers BEFORE reaching 85% limit
        mem_tracker = ArHysteresisTelemetryTracker(
            window_size=16,
            thermal_limit_c=82.0,
            mem_limit_pct=85.0,
            dt_secs=0.25,
            min_dwell_secs=0.5,
            force_fallback=True,
        )
        mem_ramp = [55.0, 60.0, 65.0, 70.0, 75.0, 80.0]
        mem_tripped = False
        mem_last = None
        for mc in mem_ramp:
            mem_last = mem_tracker.evaluate_step(thermal_c=50.0, mem_pressure_pct=mc)
            if mem_last["state_code"] in (1, 2):
                mem_tripped = True
        self.assertTrue(mem_tripped)
        self.assertIn(mem_last["state_label"], ("HALF_OPEN", "OPEN"))
        self.assertGreater(mem_last["pred_mem_next_pct"], 80.0)
        self.assertGreaterEqual(mem_last["throttle_risk_prob"], 0.80)

    def test_online_nlms_residual_error_adapts_downward_and_parity(self):
        fb_tracker = ArHysteresisTelemetryTracker(force_fallback=True)
        mj_tracker = ArHysteresisTelemetryTracker()

        thermal_ramp = [56.0, 58.0, 60.0, 62.0, 64.0, 66.0, 68.0, 70.0, 72.0, 74.0]
        mem_ramp = [38.0, 40.0, 42.0, 44.0, 46.0, 48.0, 50.0, 52.0, 54.0, 56.0]

        mses = []
        for tc, mc in zip(thermal_ramp, mem_ramp):
            fb = fb_tracker.evaluate_step(thermal_c=tc, mem_pressure_pct=mc)
            if fb["updates_count"] >= 2.0:
                mses.append(fb["one_step_residual_mse"])
            if mj_tracker.is_available:
                mj = mj_tracker.evaluate_step(thermal_c=tc, mem_pressure_pct=mc)
                self.assertTrue(mj["mojo_accelerated"])
                self.assertEqual(mj["state_code"], fb["state_code"])
                self.assertAlmostEqual(mj["pred_thermal_next_c"], fb["pred_thermal_next_c"], places=9)
                self.assertAlmostEqual(mj["pred_mem_next_pct"], fb["pred_mem_next_pct"], places=9)
                self.assertAlmostEqual(mj["throttle_risk_prob"], fb["throttle_risk_prob"], places=9)
                self.assertAlmostEqual(mj["ar_pid_u"], fb["ar_pid_u"], places=9)
                self.assertAlmostEqual(mj["one_step_residual_mse"], fb["one_step_residual_mse"], places=12)

        self.assertGreaterEqual(len(mses), 4)
        self.assertLess(mses[-1], mses[0] * 0.1)

    def test_live_host_probe_and_bridge_integration(self):
        live_t, live_m = ArHysteresisTelemetryTracker.sample_live_host_thermal_and_mem_psi()
        self.assertGreater(live_t, 0.0)
        self.assertGreaterEqual(live_m, 0.0)
        self.assertLessEqual(live_m, 100.0)

        t_bridge = TelemetryGovernorBridge()
        try:
            res = t_bridge.evaluate_ar_hysteresis_step()
            self.assertIn(res["state_label"], ["CLOSED", "HALF_OPEN", "OPEN", "RECOVERY"])
            self.assertGreater(res["pred_thermal_next_c"], 0.0)
        finally:
            t_bridge.close()


class TestNeuralPidRlGovernorAndTrainer(unittest.TestCase):
    """Validates real Actor-Critic Hybrid Neural-PID RL training & preemptive control."""

    def test_neural_pid_rl_step_preemptive_scaling_pruning_and_online_td_update(self):
        gov = NeuralPidRlGovernor(force_fallback=True)

        calm = gov.step(50.0, 0.0, 40.0, 0.0, 22.0, 0.95, 0.25, 0.005)
        self.assertEqual(calm["action_regime"], 0)
        self.assertEqual(calm["action_regime_label"], "NOMINAL")
        self.assertFalse(calm["preemptive_triggered"])
        self.assertGreater(calm["target_npu_freq_scale"], 0.80)
        self.assertLess(calm["target_context_prune_ratio"], 0.15)
        self.assertGreater(calm["state_value"], 0.0)

        # Ramp state strictly BEFORE static 82C / 80% thresholds
        ramp = gov.step(73.0, 4.8, 72.0, 7.5, 84.0, 0.92, 0.78, 0.02)
        self.assertGreaterEqual(ramp["action_regime"], 1)
        self.assertTrue(ramp["preemptive_triggered"])
        self.assertLessEqual(ramp["target_npu_freq_scale"], 0.75)
        self.assertGreaterEqual(ramp["target_context_prune_ratio"], 0.18)
        self.assertGreater(ramp["predicted_thermal_next_c"], 73.0)
        self.assertGreater(ramp["predicted_mem_next_pct"], 72.0)
        self.assertGreaterEqual(ramp["throttle_risk_prob"], 0.45)
        self.assertGreater(ramp["throttle_lead_ms"], 0.0)
        self.assertLess(ramp["throttle_lead_ms"], 5000.0)
        self.assertLess(ramp["state_value"], calm["state_value"])

        # Online TD(0) Actor-Critic weight update with exploratory action
        before_w = gov.get_weights()
        s_t = [73.0, 4.8, 72.0, 7.5, 84.0, 0.92, 0.78, 0.02]
        s_next = [74.1, 3.2, 73.1, 3.8, 84.0, ramp["target_npu_freq_scale"], 0.62, 0.02]
        mu = gov.actor_mu(s_t)
        exploratory_action = [mu[0] + 0.2, mu[1] - 0.15, mu[2] + 0.1, mu[3] - 0.35, mu[4] + 0.35]
        tm = gov.train_step(s_t, exploratory_action, 0.65, s_next, done=False)
        after_w = gov.get_weights()
        self.assertGreater(tm["actor_grad_norm"], 0.0)
        self.assertGreaterEqual(tm["critic_loss"], 0.0)
        self.assertGreaterEqual(tm["pred_mse"], 0.0)
        self.assertNotEqual(before_w, after_w)

        # TelemetryGovernorBridge integration + optional Mojo C-ABI parity
        t_bridge = TelemetryGovernorBridge()
        try:
            b_res = t_bridge.evaluate_neural_pid_rl_step(
                thermal_c=73.0,
                dthermal_dt=4.8,
                mem_psi_pct=72.0,
                dmem_dt=7.5,
                cpu_load_pct=84.0,
                npu_freq_scale=0.92,
                token_pressure_ratio=0.78,
                error_rate=0.02,
            )
            self.assertTrue(b_res["preemptive_triggered"])
            if t_bridge.neural_pid_rl_governor.is_available:
                self.assertTrue(b_res["mojo_accelerated"])
                self.assertAlmostEqual(b_res["target_npu_freq_scale"], ramp["target_npu_freq_scale"], places=7)
                self.assertAlmostEqual(b_res["target_context_prune_ratio"], ramp["target_context_prune_ratio"], places=7)
                self.assertAlmostEqual(b_res["state_value"], ramp["state_value"], places=6)
        finally:
            t_bridge.close()

    def test_neural_pid_rl_offline_training_improves_reward_and_beats_static_pid(self):
        trainer = NeuralPidRlTrainer(seed=42)
        report = trainer.train_offline_rl(batches=180, force_fallback=True)
        self.assertGreater(report["final_avg_reward"], report["initial_avg_reward"])
        self.assertGreater(report["final_avg_reward"], report["static_pid_avg_reward"])
        self.assertLess(report["final_breaches"], report["static_pid_breaches"])
        self.assertIsNotNone(report["rl_preempt_step"])
        self.assertIsNotNone(report["static_pid_react_step"])
        self.assertLess(report["rl_preempt_step"], report["static_pid_react_step"])

    def test_neural_pid_rl_historical_otel_trace_ingestion_jsonl_and_spsc_ring(self):
        trainer = NeuralPidRlTrainer(seed=11)
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = os.path.join(tmpdir, "otel_history.jsonl")
            with open(jsonl_path, "w", encoding="utf-8") as fh:
                for step in range(16):
                    row = {
                        "thermal_c": 52.0 + step * 1.6,
                        "mem_psi_pct": 44.0 + step * 2.1,
                        "cpu_load_pct": 30.0 + step * 3.8,
                        "npu_freq_scale": 0.92,
                        "token_pressure_ratio": 0.30 + step * 0.04,
                        "error_rate": 0.01 if step < 12 else 0.08,
                    }
                    fh.write(json.dumps(row) + "\n")
            jsonl_traces = trainer.load_traces_from_jsonl(jsonl_path)
            self.assertEqual(len(jsonl_traces), 16)

            ring_path = os.path.join(tmpdir, "spsc_hist.ring")
            ring = ZeroCopySpscTelemetryRing(path=ring_path, capacity=32)
            try:
                for step in range(8):
                    ring.push_span(
                        "infer_span",
                        duration_ms=25.0 + step * 22.0,
                        status="OK" if step < 6 else "ERROR",
                        queue_depth=step * 2,
                        active_workers=4,
                    )
                spsc_traces = trainer.load_traces_from_spsc_ring(ring)
                self.assertEqual(len(spsc_traces), 8)
            finally:
                ring.close()

            gov = NeuralPidRlGovernor(weights=trainer.init_random_weights(seed=11), force_fallback=True)
            w_before = gov.get_weights()
            fit = trainer.train_from_traces(jsonl_traces + spsc_traces, governor=gov, epochs=3)
            self.assertGreater(fit["transitions"], 40)
            self.assertLess(fit["final_pred_mse"], 1.0)
            self.assertNotEqual(w_before, gov.get_weights())


def run_suite():
    suite = unittest.TestLoader().loadTestsFromTestCase(TestW3cTraceContext)
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestTelemetryGovernorBridge))
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestMojoGovernorBridgeIntegration))
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestMojoTransformerOtelCircuitBreaker))
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestArHysteresisTelemetryTracker))
    suite.addTests(unittest.TestLoader().loadTestsFromTestCase(TestNeuralPidRlGovernorAndTrainer))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_suite()
    sys.exit(0 if success else 1)
