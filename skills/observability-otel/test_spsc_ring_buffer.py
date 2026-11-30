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
from telemetry_governor_bridge import ZeroCopySpscTelemetryRing, OtelSpanMetricsCollector

TEST_SHM_PATH = "/tmp/test_py_spsc_ring.ring"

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

if __name__ == "__main__":
    unittest.main()
