#!/usr/bin/env python3
"""Unit and persistence tests for Integration 3: Elephant Goldfish tiered memory."""

import sys
import tempfile
import unittest
from pathlib import Path

_DIR = Path(__file__).resolve().parent
if str(_DIR) not in sys.path:
    sys.path.insert(0, str(_DIR))

from elephant_goldfish import (
    ElephantGoldfishMemoryBridge,
    QuantizedInt8Vector,
)


class TestElephantGoldfishMemory(unittest.TestCase):
    def test_quantized_int8_roundtrip_and_compression(self) -> None:
        vec = [((i % 17) - 8) / 9.0 for i in range(128)]
        q = QuantizedInt8Vector.quantize(vec)
        blob = q.encode_zlib()
        decoded = QuantizedInt8Vector.decode_zlib(blob).dequantize()
        self.assertEqual(len(decoded), 128)
        max_err = max(abs(a - b) for a, b in zip(vec, decoded))
        self.assertLess(max_err, 0.02)
        self.assertLess(len(blob), 128 * 4)

    def test_bounded_hot_ring_evicts_to_infinite_cold_recall_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "elephant_goldfish.db"
            bridge = ElephantGoldfishMemoryBridge(db_path=db_path, hot_capacity=4, vector_dim=128)

            # First record an important historical compiler error with resolved patch
            bridge.record_compiler_error(
                diagnostic_code="E0382",
                crate_name="hgb-storage",
                file_path="crates/hgb-storage/src/ponytail_manestream.rs",
                error_message="borrow of moved value: `strand_vec` used after move in braid loop",
                patch_diff="--- a/src/ponytail.rs\n+++ b/src/ponytail.rs\n@@ -12 +12 @@\n- consume(strand_vec);\n+ consume(&strand_vec);",
                resolved=True,
                tags=["borrowck", "ponytail"],
                timestamp_ms=1_700_000_001_000,
            )

            # Record a chaos outcome with root cause & mitigation
            bridge.record_chaos_outcome(
                chaos_scenario="split_brain_raft_partition",
                exit_code=1,
                recovery_ms=420,
                root_cause="Quorum lease stalled under NPU thermal throttling",
                mitigation="Fallback to read-only shadow term and trigger headroom prune",
                tags=["chaos", "raft"],
                timestamp_ms=1_700_000_002_000,
            )

            # Push 25 noisy OTel telemetry frames: hot RAM buffer must remain <= 4
            for i in range(25):
                bridge.record_otel_event(
                    trace_id=f"trace-{i:04d}",
                    span_id=f"span-{i:04d}",
                    service_name="hgbd-governor",
                    operation_name="telemetry_sample",
                    status_code="OK",
                    latency_ms=1.2 + i * 0.1,
                    timestamp_ms=1_700_000_100_000 + i * 100,
                )

            stats = bridge.stats()
            self.assertEqual(stats["hot_buffer_len"], 4)
            self.assertEqual(stats["hot_total_evicted"], 23)
            self.assertGreaterEqual(stats["elephant_episode_count"], 23)

            # Recall evicted compiler error from cold SQLite/FTS5/HGQ8 tier
            hits = bridge.recall("borrow of moved value strand_vec ponytail", top_k=3, kind_filter="compiler_error")
            self.assertGreaterEqual(len(hits), 1)
            self.assertEqual(hits[0].source_tier, "elephant_cold")
            self.assertEqual(hits[0].episode.payload.diagnostic_code, "E0382")
            self.assertTrue(hits[0].episode.has_historical_fix())

            # Close & reopen fresh bridge (empty Goldfish RAM): historical episodes survive
            bridge.close()
            reopened = ElephantGoldfishMemoryBridge(db_path=db_path, hot_capacity=4, vector_dim=128)
            self.assertEqual(reopened.stats()["hot_buffer_len"], 0)
            self.assertEqual(reopened.stats()["elephant_episode_count"], 27)

            chaos_hits = reopened.recall("Quorum lease stalled NPU thermal", top_k=3, kind_filter="chaos_outcome")
            self.assertGreaterEqual(len(chaos_hits), 1)
            self.assertIn("headroom prune", chaos_hits[0].episode.payload.mitigation)
            reopened.close()


if __name__ == "__main__":
    unittest.main()
