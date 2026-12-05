#!/usr/bin/env python3
"""
test_headroom_context_pruner.py - Unit & Integration Tests for HeadroomContextGovernor
======================================================================================
Verifies:
1. `skills/vector-lancedb` VectorRecord schema ingestion (`from_lancedb_record`) and
   partition-grouped prune manifest emission (`to_lancedb_prune_manifest`).
2. `OtelSpanMetricsCollector` telemetry integration (reading `mem.pct` / `cpu.temp_c`
   from spans to tighten headroom dynamically and recording `headroom.context.govern`).
3. Pinned constraints & recent compiler diagnostics preservation under overflow.
4. Cosine deduplication collapsing near-duplicate vector chunks.
5. Hierarchical structural summarization of evicted middle-tier AST chunks.
6. Thermal (>78.0 C) and memory PSI (>80.0%) budget shrink behavior.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from headroom_context_pruner import (
    ContextChunk,
    ContextChunkKind,
    HeadroomContextGovernor,
    HeadroomPolicy,
    cosine_similarity,
    estimate_structured_tokens,
)
from telemetry_governor_bridge import OtelSpanMetricsCollector


class TestHeadroomContextGovernor(unittest.TestCase):
    def setUp(self):
        self.governor = HeadroomContextGovernor()

    def test_preserves_pinned_and_recent_diagnostics_under_overflow(self):
        policy = HeadroomPolicy(max_context_tokens=300, target_headroom_ratio=0.15)
        bloated = "Compiling tokio v1.43.0...\n" * 40
        chunks = [
            ContextChunk(
                id="pin-1",
                source_path="CLAUDE.md",
                kind=ContextChunkKind.PINNED_CONSTRAINT,
                content="Never mock CRDT convergence or bypass HMAC verification.",
                importance_score=0.95,
                turn_index=1,
            ),
            ContextChunk(
                id="tool-spew",
                source_path="build.log",
                kind=ContextChunkKind.TOOL_OUTPUT,
                content=bloated,
                importance_score=0.75,
                turn_index=2,
            ),
            ContextChunk(
                id="err-latest",
                source_path="crates/hgb-core/src/lib.rs",
                kind=ContextChunkKind.COMPILER_ERROR,
                content="error[E0308]: mismatched types: expected String, found &str",
                importance_score=0.92,
                turn_index=10,
            ),
        ]

        res = self.governor.govern_context(chunks, policy)
        retained_ids = {c.id for c in res.retained_chunks}
        self.assertIn("pin-1", retained_ids)
        self.assertIn("err-latest", retained_ids)
        self.assertIn("tool-spew", res.evicted_chunk_ids)
        self.assertIn("tool-spew", res.lancedb_prune_ids)
        self.assertLessEqual(res.final_tokens, policy.max_context_tokens)

    def test_lancedb_vector_record_dedup_and_prune_manifest(self):
        policy = HeadroomPolicy(max_context_tokens=4096, semantic_dedup_threshold=0.92)
        records = [
            {
                "id": "vec-dup-old",
                "vector": [0.81, 0.49, 0.31, 0.10],
                "text": "pub fn verify_hmac(key: &[u8]) -> bool { true }",
                "metadata": {
                    "file_path": "crates/hgb-mesh/src/secure_transport.rs",
                    "kind": "AstSymbol",
                    "importance_score": 0.70,
                    "turn_index": 2,
                },
                "timestamp": 1731000001,
                "partition": "codebase",
            },
            {
                "id": "vec-canon-new",
                "vector": [0.80, 0.50, 0.30, 0.10],
                "text": "pub fn verify_hmac(key: &[u8], tag: &[u8; 32]) -> bool { constant_time(key, tag) }",
                "metadata": {
                    "file_path": "crates/hgb-mesh/src/secure_transport.rs",
                    "kind": "AstSymbol",
                    "importance_score": 0.90,
                    "turn_index": 8,
                },
                "timestamp": 1731000008,
                "partition": "codebase",
            },
            {
                "id": "vec-other",
                "vector": [0.0, 0.1, 0.2, 0.98],
                "text": "Distributed Raft consensus snapshot persistence",
                "metadata": {
                    "source_path": "crates/hgb-mesh/src/raft_persistent_log.rs",
                    "kind": "MemoryNote",
                    "importance_score": 0.80,
                    "turn_index": 8,
                },
                "timestamp": 1731000009,
                "partition": "interaction",
            },
        ]

        self.assertGreater(
            cosine_similarity(records[0]["vector"], records[1]["vector"]),
            0.99,
        )

        res = self.governor.govern_lancedb_records(records, policy)
        self.assertEqual(len(res.deduplicated_refs), 1)
        self.assertEqual(res.deduplicated_refs[0].collapsed_chunk_id, "vec-dup-old")
        self.assertEqual(res.deduplicated_refs[0].canonical_chunk_id, "vec-canon-new")
        self.assertIn("vec-dup-old", res.lancedb_prune_ids)

        manifest = res.to_lancedb_prune_manifest()
        self.assertEqual(manifest["lancedb_prune_by_partition"]["codebase"], ["vec-dup-old"])
        self.assertTrue(manifest["context_merkle_digest"].startswith("hgb-ctx-"))

    def test_hierarchical_ast_structural_summarization(self):
        large_ast = (
            "pub struct HeadroomEngine {\n"
            "    pub max_tokens: usize,\n"
            "}\n\n"
            "impl HeadroomEngine {\n"
            "    pub fn compact(&self, chunks: &[String]) -> usize {\n"
            + ("        let mut acc = 0usize;\n" * 45)
            + "        acc\n    }\n}\n"
        )
        pin = ContextChunk(
            id="pin",
            source_path="SPEC.md",
            kind=ContextChunkKind.PINNED_CONSTRAINT,
            content="Keep core invariants.",
            importance_score=1.0,
            turn_index=1,
        )
        ast_chunk = ContextChunk(
            id="ast-large",
            source_path="crates/hgb-core/src/headroom.rs",
            kind=ContextChunkKind.AST_SYMBOL,
            content=large_ast,
            importance_score=0.75,
            turn_index=5,
        )
        self.assertGreater(ast_chunk.token_count, 180)

        target_budget = pin.token_count + 90
        policy = HeadroomPolicy(
            max_context_tokens=int(target_budget / 0.85) + 1,
            target_headroom_ratio=0.15,
        )

        res = self.governor.govern_context([pin, ast_chunk], policy)
        self.assertEqual(len(res.structural_summaries), 1)
        summary = res.structural_summaries[0]
        self.assertEqual(summary.id, "summary:ast-large")
        self.assertIn("pub struct HeadroomEngine", summary.content)
        self.assertIn("pub fn compact", summary.content)
        self.assertLess(summary.token_count, ast_chunk.token_count // 2)
        self.assertIn("ast-large", res.lancedb_prune_ids)
        self.assertLessEqual(res.final_tokens, res.pressure_report.target_retained_tokens)

    def test_otel_telemetry_pressure_tightening_and_span_emission(self):
        collector = OtelSpanMetricsCollector(window_size=50)
        collector.record_span(
            "host.hardware.telemetry",
            12.4,
            attributes={"mem.pct": 87.5, "cpu.temp_c": 81.0},
        )

        base = HeadroomPolicy(max_context_tokens=300, target_headroom_ratio=0.15, pressure_shrink_factor=0.5)
        tight_policy = self.governor.build_policy_from_otel(base_policy=base, collector=collector)

        self.assertAlmostEqual(tight_policy.memory_psi_pct, 87.5)
        self.assertAlmostEqual(tight_policy.thermal_c, 81.0)

        chunks = [
            ContextChunk(
                id="pin",
                source_path="SPEC.md",
                kind=ContextChunkKind.PINNED_CONSTRAINT,
                content="Anchor constraint.",
                importance_score=1.0,
                turn_index=1,
            )
        ] + [
            ContextChunk(
                id=f"mem-{i}",
                source_path=f"src/m{i}.rs",
                kind=ContextChunkKind.MEMORY_NOTE,
                content=f"Memory note {i} recording distributed mesh state transitions and OTel metrics.",
                importance_score=0.5 + i * 0.04,
                turn_index=i + 1,
                embedding=[float((i + 1) % 3), float((i + 2) % 5), 0.3, 0.7],
            )
            for i in range(8)
        ]

        res = self.governor.govern_context(chunks, tight_policy, collector=collector)
        self.assertTrue(res.pressure_report.pressure_triggered)
        self.assertTrue(res.pressure_report.memory_psi_triggered)
        self.assertTrue(res.pressure_report.thermal_triggered)
        self.assertEqual(res.pressure_report.effective_budget_tokens, 150)
        self.assertGreater(len(res.lancedb_prune_ids), 0)

        # Verify OTel span recorded cleanly
        with collector._lock:
            span_names = [s.name for s in collector._spans]
            last_span = collector._spans[-1]
        self.assertIn("headroom.context.govern", span_names)
        self.assertTrue(last_span.attributes["headroom.pressure_triggered"])
        self.assertGreater(estimate_structured_tokens("fn x() -> u64 { 1 }", ContextChunkKind.AST_SYMBOL), 3)


if __name__ == "__main__":
    unittest.main()
