#!/usr/bin/env python3
"""Unit tests for skills/vector-lancedb/ponytail_manestream.py."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ponytail_manestream import (  # noqa: E402
    BraidConfig,
    MultiAgentHandoffBraid,
    PonytailManestream,
    PonytailStrandNode,
    compute_ponytail_embedding,
)


class TestPonytailManestream(unittest.TestCase):
    def test_chronological_alignment_and_ast_ancestor_preservation_under_tight_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src_stream"
            dst_dir = Path(tmp) / "dst_stream"
            dim = 64

            stream = PonytailManestream.open_or_create(src_dir, dimension=dim)

            root_mod = PonytailStrandNode(
                node_hash="ast-root-mod",
                strand_id="strand-architect",
                agent_role="architect",
                lamport_ts=1,
                timestamp_ms=10_000,
                sequence_id=1,
                file_path="crates/hgb-storage/src/lib.rs",
                symbol_path="hgb_storage",
                ast_kind="module",
                ast_summary="Root storage crate AST module",
                salience=0.15,
                token_estimate=35,
            )
            parent_struct = PonytailStrandNode(
                node_hash="ast-parent-struct",
                parent_hash="ast-root-mod",
                strand_id="strand-architect",
                agent_role="architect",
                lamport_ts=2,
                timestamp_ms=10_010,
                sequence_id=2,
                file_path="crates/hgb-storage/src/engine.rs",
                symbol_path="hgb_storage::StorageEngine",
                ast_kind="struct",
                ast_summary="Transactional vector engine struct with RwLock slot map",
                salience=0.20,
                token_estimate=40,
            )
            helper_trait = PonytailStrandNode(
                node_hash="ast-helper-trait",
                parent_hash="ast-root-mod",
                strand_id="strand-reviewer",
                agent_role="reviewer",
                lamport_ts=4,
                timestamp_ms=10_020,
                sequence_id=1,
                file_path="crates/hgb-storage/src/traits.rs",
                symbol_path="hgb_storage::WriteGuardFence",
                ast_kind="trait",
                ast_summary="Invariant trait guarding write lock acquisition",
                salience=0.18,
                token_estimate=35,
            )
            patch_fn = PonytailStrandNode(
                node_hash="ast-patch-fn",
                parent_hash="ast-parent-struct",
                depends_on=["ast-helper-trait"],
                strand_id="strand-patcher",
                agent_role="coder",
                lamport_ts=12,
                timestamp_ms=10_100,
                sequence_id=1,
                file_path="crates/hgb-storage/src/engine.rs",
                symbol_path="hgb_storage::StorageEngine::commit_slot",
                ast_kind="fn",
                ast_summary="Fix borrow E0596 by upgrading read guard to write guard",
                content_snippet="let mut slots = self.slots.write()?; slots.insert(k, v);",
                salience=1.8,
                token_estimate=45,
            )

            chatter_vec = compute_ponytail_embedding(
                "agent heartbeat polling idle telemetry loop status unchanged",
                dim,
            )
            batch = [patch_fn, helper_trait, parent_struct, root_mod]
            for i in range(18):
                batch.append(
                    PonytailStrandNode(
                        node_hash=f"ast-chatter-{i:02d}",
                        strand_id="strand-verifier" if i % 2 == 0 else "strand-patcher",
                        agent_role="verifier",
                        lamport_ts=5 + (i % 6),
                        timestamp_ms=10_030 + i,
                        sequence_id=i + 1,
                        file_path="crates/hgb-storage/src/poll.rs",
                        symbol_path="hgb_storage::poll::heartbeat",
                        ast_kind="note",
                        ast_summary="agent heartbeat polling idle telemetry loop status unchanged",
                        salience=0.65,
                        token_estimate=30,
                        vector=list(chatter_vec),
                    )
                )

            stream.ingest_strand_batch(batch)
            self.assertEqual(len(stream), 22)
            self.assertEqual(stream.lance_count(), 22)

            # 1. Align streams chronologically across concurrent strands
            aligned, align_receipt = stream.align_streams()
            self.assertEqual(len(aligned), 22)
            self.assertTrue(align_receipt.chronological_monotonic_verified)
            self.assertTrue(align_receipt.structural_continuity_verified)
            self.assertEqual(align_receipt.strand_count, 4)
            self.assertEqual(aligned[0].node_hash, "ast-root-mod")
            self.assertEqual(aligned[-1].node_hash, "ast-patch-fn")
            for i in range(len(aligned) - 1):
                self.assertLessEqual(aligned[i].canonical_order_key(), aligned[i + 1].canonical_order_key())

            # 2. Anti-saturation braiding under tight caps: never drops parent_hash / depends_on
            cfg = BraidConfig(
                max_vectors=4,
                max_tokens=165,
                cosine_dedup_threshold=0.95,
                focus_query_text="commit_slot E0596 write guard",
            )
            braid = stream.export_handoff_braid("handoff-alpha", cfg)
            self.assertTrue(braid.verify_integrity())
            self.assertGreaterEqual(braid.alignment_receipt.deduplicated_saturated_nodes, 14)
            retained_hashes = {n.node_hash for n in braid.nodes}
            self.assertEqual(
                retained_hashes,
                {"ast-root-mod", "ast-parent-struct", "ast-helper-trait", "ast-patch-fn"},
            )
            self.assertLessEqual(braid.alignment_receipt.total_tokens, 165)

            # Even when strand_filter targets only strand-patcher and max_vectors=2 (ultra-tight),
            # structural ancestors from strand-architect and strand-reviewer remain preserved!
            ultra_braid = stream.braid_and_align(
                "handoff-ultra",
                BraidConfig(
                    max_vectors=2,
                    max_tokens=90,
                    strand_filter=["strand-patcher"],
                    pinned_hashes=["ast-patch-fn"],
                ),
            )
            self.assertTrue(ultra_braid.verify_integrity())
            self.assertEqual(
                {n.node_hash for n in ultra_braid.nodes},
                {"ast-root-mod", "ast-parent-struct", "ast-helper-trait", "ast-patch-fn"},
            )

            # 3. Serialization, tamper rejection, import, and disk reopen
            raw_json = braid.to_json()
            decoded = MultiAgentHandoffBraid.from_json(raw_json)
            self.assertTrue(decoded.verify_integrity())

            peer = PonytailManestream.open_or_create(dst_dir, dimension=dim)
            tampered = MultiAgentHandoffBraid.from_json(raw_json)
            tampered.nodes[0].ast_summary += " [tampered]"
            self.assertFalse(tampered.verify_integrity())
            with self.assertRaises(ValueError):
                peer.import_handoff_braid(tampered)
            self.assertEqual(len(peer), 0)

            report = peer.import_handoff_braid(decoded)
            self.assertEqual(report.imported_nodes, 4)
            peer.close()

            reopened = PonytailManestream.open_or_create(dst_dir, dimension=dim)
            self.assertEqual(len(reopened), 4)
            self.assertEqual(reopened.lance_count(), 4)
            ctx = reopened.query_aligned_context(
                query_text="commit_slot write guard E0596",
                top_k=1,
                expand_ancestors=True,
            )
            self.assertTrue(ctx.structural_continuity_verified)
            self.assertEqual(
                {n.node_hash for n in ctx.chronological_context},
                {"ast-root-mod", "ast-parent-struct", "ast-helper-trait", "ast-patch-fn"},
            )
            for i in range(len(ctx.chronological_context) - 1):
                self.assertLessEqual(
                    ctx.chronological_context[i].canonical_order_key(),
                    ctx.chronological_context[i + 1].canonical_order_key(),
                )
            reopened.close()
            stream.close()


if __name__ == "__main__":
    unittest.main()
