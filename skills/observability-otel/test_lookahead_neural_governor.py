#!/usr/bin/env python3
import os
import sys
import uuid
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from telemetry_governor_bridge import (
    LookaheadNeuralGovernorClient,
    ZeroCopySpscTelemetryRing,
    SHED_TIER_BACKGROUND_DREAM,
    SHED_TIER_DOC_HARVEST,
    SHED_TIER_SPECULATIVE_INDEXING,
)


def _shm_temp_path(tag: str) -> str:
    base = "/dev/shm" if (os.path.exists("/dev/shm") and os.access("/dev/shm", os.W_OK)) else "/tmp"
    return os.path.join(base, f"hgb_py_lookahead_{tag}_{os.getpid()}_{uuid.uuid4().hex[:8]}.ring")


def _build_cycle(mem_limit_mb: float = 2048.0):
    frames = []
    for i in range(64):
        phase = i % 32
        if phase < 10:
            frames.append({
                "cpu_load_pct": 18.0 + phase * 0.4,
                "current_mem_mb": 500.0 + phase * 3.0,
                "mem_limit_mb": mem_limit_mb,
                "mem_alloc_trend_mb_s": 1.5,
                "p99_latency_ms": 18.0 + phase * 0.5,
                "queue_depth": 0,
                "thermal_c": 46.0 + phase * 0.2,
                "ast_token_velocity": 750.0,
                "error_rate": 0.002,
                "active_workers": 4,
                "npu_util_pct": 25.0,
            })
        elif phase < 19:
            k = float(phase - 10)
            frames.append({
                "cpu_load_pct": 38.0 + k * 4.5,
                "current_mem_mb": 760.0 + k * 92.0,  # <= 1496 MB (73% < 80% threshold)
                "mem_limit_mb": mem_limit_mb,
                "mem_alloc_trend_mb_s": 140.0 + k * 18.0,
                "p99_latency_ms": 45.0 + k * 12.5,   # <= 145 ms (< 180 ms SLA)
                "queue_depth": int(round(2.0 + k * 0.85)),  # <= 9 (< 10)
                "thermal_c": 53.0 + k * 2.3,         # <= 71.4 C (< 80 C)
                "ast_token_velocity": 2200.0 + k * 650.0,
                "error_rate": 0.005 + k * 0.002,
                "active_workers": 4,
                "npu_util_pct": 80.0,
            })
        elif phase < 26:
            k = float(phase - 19)
            frames.append({
                "cpu_load_pct": 92.0,
                "current_mem_mb": 1720.0 + k * 28.0,
                "mem_limit_mb": mem_limit_mb,
                "mem_alloc_trend_mb_s": 195.0,
                "p99_latency_ms": 215.0 + k * 12.0,
                "queue_depth": int(16 + k),
                "thermal_c": 82.0 + k * 0.4,
                "ast_token_velocity": 9200.0,
                "error_rate": 0.07,
                "active_workers": 8,
                "npu_util_pct": 95.0,
            })
        else:
            k = float(phase - 26)
            frames.append({
                "cpu_load_pct": 52.0 - k * 5.0,
                "current_mem_mb": 1100.0 - k * 90.0,
                "mem_limit_mb": mem_limit_mb,
                "mem_alloc_trend_mb_s": -150.0,
                "p99_latency_ms": 85.0 - k * 10.0,
                "queue_depth": max(0, int(3 - k * 0.5)),
                "thermal_c": 62.0 - k * 2.0,
                "ast_token_velocity": 1800.0,
                "error_rate": 0.008,
                "active_workers": 4,
                "npu_util_pct": 35.0,
            })
    return frames


class TestLookaheadNeuralGovernor(unittest.TestCase):
    def test_mojo_ctypes_shm_training_and_pre_breach_shedding(self):
        client = LookaheadNeuralGovernorClient(seed=42)
        self.assertTrue(client.is_available, "Expected libhgb_mojo_governor.so with lookahead exports")

        summary = client.quantized_weights_summary()
        self.assertTrue(summary["initialized"])
        self.assertTrue(summary["mojo_accelerated"])
        self.assertGreater(summary["nonzero_int8_weights"], 200)
        self.assertGreaterEqual(summary["min_int8"], -127)
        self.assertLessEqual(summary["max_int8"], 127)
        self.assertGreater(summary["min_scale"], 0.0)

        shm_path = _shm_temp_path("train")
        tail_shm_path = _shm_temp_path("tail")
        frames = _build_cycle(2048.0)

        try:
            ring = ZeroCopySpscTelemetryRing(path=shm_path, capacity=128)
            try:
                for idx, f in enumerate(frames):
                    seq = client.push_lookahead_frame_to_shm(ring, name=f"frame_{idx}", **f)
                    self.assertIsNotNone(seq)
            finally:
                ring.close()

            report = client.train_from_shm(
                shm_path,
                window_len=8,
                lookahead_steps=5,
                mem_limit_mb=2048.0,
                learning_rate=0.015,
                epochs=28,
                advance_tail=False,
            )
            self.assertTrue(report["mojo_accelerated"])
            self.assertEqual(report["records_read"], 64)
            self.assertGreaterEqual(report["windows_trained"], 500)
            self.assertLess(
                report["final_epoch_mse"],
                report["initial_epoch_mse"] * 0.50,
                f"Expected MSE drop: {report}",
            )

            # Calm nominal check
            calm_fc = client.infer_500ms(frames[0:8], mem_limit_mb=2048.0)
            self.assertTrue(calm_fc["mojo_accelerated"])
            self.assertEqual(calm_fc["action_code"], 0)
            self.assertEqual(calm_fc["shed_task_mask"], 0)
            self.assertEqual(calm_fc["npu_clock_gate_pct"], 0.0)
            self.assertFalse(calm_fc["preemptive_shed_active"])

            # Pre-breach rising ramp check (strictly below threshold on current frame)
            pre_ramp = frames[11:19]
            self.assertLess(pre_ramp[-1]["current_mem_mb"], 2048.0 * 0.78)
            self.assertLess(pre_ramp[-1]["p99_latency_ms"], 170.0)
            self.assertLess(pre_ramp[-1]["thermal_c"], 76.0)
            self.assertLess(pre_ramp[-1]["queue_depth"], 10)

            pre_fc = client.infer_500ms(pre_ramp, mem_limit_mb=2048.0)
            self.assertTrue(pre_fc["mojo_accelerated"])
            self.assertGreaterEqual(pre_fc["spike_prob_500ms"], 0.55)
            self.assertTrue(pre_fc["preemptive_shed_active"])
            self.assertGreaterEqual(pre_fc["action_code"], 2)
            self.assertGreaterEqual(pre_fc["npu_clock_gate_pct"], 40.0)
            self.assertNotEqual(pre_fc["shed_task_mask"] & SHED_TIER_SPECULATIVE_INDEXING, 0)
            self.assertNotEqual(pre_fc["shed_task_mask"] & SHED_TIER_DOC_HARVEST, 0)
            self.assertNotEqual(pre_fc["shed_task_mask"] & SHED_TIER_BACKGROUND_DREAM, 0)

            plan = client.evaluate_shedding_plan(
                pre_fc,
                [
                    {"task_id": "inference_router", "tier_bit": 0},
                    {"task_id": "ast_speculative_indexer", "tier_bit": SHED_TIER_SPECULATIVE_INDEXING},
                    {"task_id": "docs_harvester", "tier_bit": SHED_TIER_DOC_HARVEST},
                    {"task_id": "dream_consolidator", "tier_bit": SHED_TIER_BACKGROUND_DREAM},
                ],
            )
            self.assertIn("ast_speculative_indexer", plan["shed_task_ids"])
            self.assertIn("docs_harvester", plan["shed_task_ids"])
            self.assertIn("dream_consolidator", plan["shed_task_ids"])
            self.assertEqual(plan["retained_task_ids"], ["inference_router"])

            # Direct SHM ring tail inference
            tail_ring = ZeroCopySpscTelemetryRing(path=tail_shm_path, capacity=32)
            try:
                for idx, f in enumerate(pre_ramp):
                    client.push_lookahead_frame_to_shm(tail_ring, name=f"tail_{idx}", **f)
            finally:
                tail_ring.close()

            shm_fc = client.infer_from_shm(tail_shm_path, window_len=8, mem_limit_mb=2048.0)
            self.assertTrue(shm_fc["mojo_accelerated"])
            self.assertGreaterEqual(shm_fc["spike_prob_500ms"], 0.55)
            self.assertNotEqual(shm_fc["shed_task_mask"], 0)
            self.assertGreaterEqual(shm_fc["npu_clock_gate_pct"], 40.0)
        finally:
            for p in (shm_path, tail_shm_path):
                if os.path.exists(p):
                    os.remove(p)

    def test_mojo_vs_python_fallback_parity(self):
        mojo_client = LookaheadNeuralGovernorClient(seed=1337, force_fallback=False)
        self.assertTrue(mojo_client.is_available)
        py_client = LookaheadNeuralGovernorClient(seed=1337, force_fallback=True)
        self.assertFalse(py_client.is_available)

        frames = _build_cycle(2048.0)[11:19]
        tm_m = mojo_client.train_step(frames, 1.0, 1780.0, 220.0, 2048.0, 0.015)
        tm_p = py_client.train_step(frames, 1.0, 1780.0, 220.0, 2048.0, 0.015)
        self.assertTrue(tm_m["mojo_accelerated"])
        self.assertFalse(tm_p["mojo_accelerated"])
        self.assertAlmostEqual(tm_m["mse_before"], tm_p["mse_before"], places=9)
        self.assertAlmostEqual(tm_m["mse_after"], tm_p["mse_after"], places=9)

        fc_m = mojo_client.infer_500ms(frames, mem_limit_mb=2048.0)
        fc_p = py_client.infer_500ms(frames, mem_limit_mb=2048.0)
        self.assertAlmostEqual(fc_m["spike_prob_500ms"], fc_p["spike_prob_500ms"], places=9)
        self.assertAlmostEqual(fc_m["pred_mem_mb_500ms"], fc_p["pred_mem_mb_500ms"], places=6)
        self.assertAlmostEqual(fc_m["pred_p99_ms_500ms"], fc_p["pred_p99_ms_500ms"], places=6)
        self.assertAlmostEqual(fc_m["npu_clock_gate_pct"], fc_p["npu_clock_gate_pct"], places=9)
        self.assertEqual(fc_m["shed_task_mask"], fc_p["shed_task_mask"])
        self.assertEqual(fc_m["action_code"], fc_p["action_code"])


if __name__ == "__main__":
    unittest.main()
