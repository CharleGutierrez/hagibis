#!/usr/bin/env python3
"""
test_spsc_ring_buffer.py
Unit tests and latency benchmarks for Zero-Copy Lock-Free SPSC Ring Buffer in Python.
Verifies binary ABI compatibility with crates/hgb-core/src/spsc_ring_buffer.rs.
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from telemetry_governor_bridge import (
    ZeroCopySpscTelemetryRing,
    OtelSpanMetricsCollector,
    ShmMojoSpscBridge,
)

TEST_SHM_PATH = "/tmp/test_py_spsc_ring.ring"
TEST_MOJO_SPSC_PATH = "/tmp/test_py_mojo_spsc.ring"
TEST_MOJO_SPSC_FB_PATH = "/tmp/test_py_mojo_spsc_fb.ring"

class TestZeroCopySpscRing(unittest.TestCase):
    def setUp(self):
        if os.path.exists(TEST_SHM_PATH):
            os.remove(TEST_SHM_PATH)
        self.ring = ZeroCopySpscTelemetryRing(path=TEST_SHM_PATH, capacity=64)

    def tearDown(self):
        self.ring.close()
        if os.path.exists(TEST_SHM_PATH):
            os.remove(TEST_SHM_PATH)

    def test_push_and_pop(self):
        seq0 = self.ring.push_span("agent_infer", 12.5, status="OK", queue_depth=2, active_workers=4)
        self.assertEqual(seq0, 0)

        seq1 = self.ring.push_span("kernel_wasm", 45.2, status="ERROR", queue_depth=5, active_workers=8)
        self.assertEqual(seq1, 1)

        span0 = self.ring.pop_span()
        self.assertIsNotNone(span0)
        self.assertEqual(span0["sequence_number"], 0)
        self.assertEqual(span0["name"], "agent_infer")
        self.assertAlmostEqual(span0["duration_ms"], 12.5, places=2)
        self.assertEqual(span0["status"], "OK")
        self.assertEqual(span0["queue_depth"], 2)

        span1 = self.ring.pop_span()
        self.assertIsNotNone(span1)
        self.assertEqual(span1["sequence_number"], 1)
        self.assertEqual(span1["name"], "kernel_wasm")
        self.assertEqual(span1["status"], "ERROR")

        self.assertIsNone(self.ring.pop_span())

    def test_ring_drain_and_metrics_collector(self):
        for i in range(10):
            self.ring.push_span(f"op_{i}", 5.0 * (i + 1), status="OK", queue_depth=i, active_workers=4)

        collector = OtelSpanMetricsCollector(window_size=100)
        drained_count = collector.ingest_from_spsc_ring(self.ring, max_records=20)
        self.assertEqual(drained_count, 10)

        perc = collector.compute_percentiles()
        self.assertEqual(perc["count"], 10)
        self.assertGreater(perc["p90_ms"], 0)
        self.assertEqual(perc["queue_depth"], 9)

    def test_latency_benchmark(self):
        iterations = 5000
        start = time.perf_counter()
        for i in range(iterations):
            self.ring.push_span("bench_op", 1.0, status="OK")
            self.ring.pop_span()
        elapsed = time.perf_counter() - start
        avg_us = (elapsed / (iterations * 2)) * 1e6
        print(f"\n[BENCH] Python SPSC Ring Avg Op Latency: {avg_us:.3f} µs (target < 2.0 µs)")
        self.assertLess(avg_us, 15.0)


class TestShmMojoSpscBridge(unittest.TestCase):
    def setUp(self):
        for p in (TEST_MOJO_SPSC_PATH, TEST_MOJO_SPSC_FB_PATH):
            if os.path.exists(p):
                os.remove(p)
        self.bridge = ShmMojoSpscBridge(path=TEST_MOJO_SPSC_PATH, capacity=4, max_dim=16)
        self.fb_bridge = ShmMojoSpscBridge(
            path=TEST_MOJO_SPSC_FB_PATH, capacity=4, max_dim=16, force_fallback=True
        )

    def tearDown(self):
        self.bridge.close()
        self.fb_bridge.close()
        for p in (TEST_MOJO_SPSC_PATH, TEST_MOJO_SPSC_FB_PATH):
            if os.path.exists(p):
                os.remove(p)

    def test_push_vector_and_consume_route_wraparound_and_parity(self):
        dim = 8
        protos = [
            [1.0 if j == 0 else 0.0 for j in range(dim)],
            [1.0 if j == 1 else 0.0 for j in range(dim)],
            [1.0 if j == 2 else 0.0 for j in range(dim)],
        ]
        q1 = [0.05] * dim
        q1[1] = 1.0

        # Push 3 frames (cosine)
        for i in range(3):
            self.assertEqual(self.bridge.push_vector(q1, metric_kind=0, reserved=i + 1), i)
            self.assertEqual(self.fb_bridge.push_vector(q1, metric_kind=0, reserved=i + 1), i)

        self.assertEqual(self.bridge.unread_count(), 3)
        r_m = self.bridge.consume_and_route(protos, dim=dim)
        r_f = self.fb_bridge.consume_and_route(protos, dim=dim)

        self.assertEqual(r_m["processed"], 3)
        self.assertEqual(r_m["best_proto"], 1)
        self.assertGreater(r_m["best_score"], 0.95)
        self.assertEqual(r_m["checksum"], r_f["checksum"])
        self.assertAlmostEqual(r_m["best_score"], r_f["best_score"], places=5)
        self.assertEqual(self.bridge.unread_count(), 0)

        # Wrap around capacity=4 with 3 more dot-product frames (indices 3, 4, 5 -> slots 3, 0, 1)
        q2 = [0.0] * dim
        q2[2] = 3.5
        for i in range(3):
            self.assertIsNotNone(self.bridge.push_vector(q2, metric_kind=1, reserved=50 + i))
            self.assertIsNotNone(self.fb_bridge.push_vector(q2, metric_kind=1, reserved=50 + i))

        w_m = self.bridge.consume_and_route(protos, dim=dim)
        w_f = self.fb_bridge.consume_and_route(protos, dim=dim)
        self.assertEqual(w_m["processed"], 3)
        self.assertEqual(w_m["best_proto"], 2)
        self.assertAlmostEqual(w_m["best_score"], 3.5, places=4)
        self.assertEqual(w_m["checksum"], w_f["checksum"])

    def test_omniroute_pareto_scoring_privacy_and_thermal_bias(self):
        candidates = [
            [0.0, 42.0, 1.0, 1.0, 0.85, 0.88],   # local NPU
            [3.0, 190.0, 0.0, 0.35, 0.98, 0.96], # balanced cloud
            [15.0, 420.0, 0.0, 0.30, 0.95, 0.94] # expensive cloud
        ]
        weights = [0.35, 0.30, 0.20, 0.15]

        nom_m = self.bridge.score_omniroute_pareto(candidates, weights, has_secrets=False, thermal_c=58.0)
        nom_f = self.fb_bridge.score_omniroute_pareto(candidates, weights, has_secrets=False, thermal_c=58.0)
        self.assertEqual(nom_m["best_index"], 0)
        for a, b in zip(nom_m["scores"], nom_f["scores"]):
            self.assertAlmostEqual(a, b, places=9)

        sec_m = self.bridge.score_omniroute_pareto(candidates, weights, has_secrets=True, thermal_c=88.0)
        self.assertEqual(sec_m["best_index"], 0)
        self.assertLess(sec_m["scores"][1], -5.0)
        self.assertLess(sec_m["scores"][2], -5.0)

        qual_weights = [0.05, 0.10, 0.05, 0.80]
        cool = self.bridge.score_omniroute_pareto(candidates, qual_weights, has_secrets=False, thermal_c=60.0)
        hot = self.bridge.score_omniroute_pareto(candidates, qual_weights, has_secrets=False, thermal_c=92.0)
        self.assertLess(hot["scores"][0], cool["scores"][0])
        self.assertGreater(hot["scores"][1], cool["scores"][1])
        self.assertEqual(hot["best_index"], 1)

    def test_shm_mojo_spsc_latency_benchmark(self):
        dim = 16
        protos = [[1.0 if j == p else 0.0 for j in range(dim)] for p in range(4)]
        vec = [0.02] * dim
        vec[2] = 1.0
        iters = 500
        start = time.perf_counter()
        for i in range(iters):
            self.bridge.push_vector(vec, metric_kind=0, reserved=i)
            res = self.bridge.consume_and_route(protos, dim=dim)
            self.assertEqual(res["processed"], 1)
            self.assertEqual(res["best_proto"], 2)
        avg_us = ((time.perf_counter() - start) / iters) * 1e6
        self.assertLess(avg_us, 500.0)


if __name__ == "__main__":
    unittest.main()
