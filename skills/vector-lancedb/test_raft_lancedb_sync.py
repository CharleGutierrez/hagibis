#!/usr/bin/env python3
"""Unit tests for skills/vector-lancedb/raft_lancedb_sync.py."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from raft_lancedb_sync import (  # noqa: E402
    AstOptimizationVectorRecord,
    LanceDatasetSnapshotBundle,
    LanceDbLocalDataset,
    SnapshotChunkAccumulator,
    blake3_hex,
    build_install_snapshot_chunks,
    compute_ast_embedding,
    open_hglr_frame,
    seal_hglr_frame,
)


class TestRaftLanceDbSync(unittest.TestCase):
    def test_pure_python_blake3_known_vectors(self) -> None:
        # Official BLAKE3 test vectors for "" and "abc"
        self.assertEqual(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            blake3_hex(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Multi-chunk (>1024 bytes) sanity consistency
        large = b"hagibis-ast-vector-" * 200
        self.assertEqual(len(blake3_hex(large)), 64)
        self.assertEqual(blake3_hex(large), blake3_hex(large))

    def test_snapshot_bundle_export_restore_tamper_rejection_and_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src.lance"
            dst_dir = Path(tmp) / "dst.lance"

            src_db = LanceDbLocalDataset.open_or_create(src_dir, dimension=32, metric="Cosine")
            rec1 = AstOptimizationVectorRecord(
                path_id="ast-simd-unroll",
                ast_pattern="for i in 0..n { sum += a[i] * b[i]; }",
                optimization_pass="avx2_fma_unroll",
                speedup_ratio=3.8,
                embedding=compute_ast_embedding("avx2_fma_unroll for i in 0..n sum += a[i] * b[i]", 32),
                partition="ast_opt",
                source_node_id="node-1",
            )
            rec2 = AstOptimizationVectorRecord(
                path_id="ast-dead-code",
                ast_pattern="if false { unreachable_branch(); }",
                optimization_pass="dead_branch_elim",
                speedup_ratio=1.25,
                embedding=compute_ast_embedding("dead_branch_elim unreachable_branch", 32),
                partition="ast_opt",
                source_node_id="node-2",
            )
            rec3 = AstOptimizationVectorRecord(
                path_id="ast-mmap-zero-copy",
                ast_pattern="slice::from_raw_parts(mmap_ptr, dim)",
                optimization_pass="zero_copy_mmap_scan",
                speedup_ratio=6.4,
                embedding=compute_ast_embedding("zero_copy_mmap_scan slice from_raw_parts", 32),
                partition="ast_opt",
                source_node_id="node-3",
            )
            src_db.upsert([rec1, rec2])
            src_db.upsert([rec3])
            self.assertEqual(src_db.count(), 3)

            # Tombstone rec2 and export compacted snapshot bundle
            self.assertTrue(src_db.delete("ast-dead-code"))
            self.assertEqual(src_db.count(), 2)

            bundle = src_db.export_snapshot_bundle()
            self.assertTrue(bundle.verify_integrity())
            self.assertEqual(len(bundle.fragments), 1)
            self.assertEqual(bundle.fragments[0].record_count, 2)

            # Serialize round-trip preserves BLAKE3
            decoded = LanceDatasetSnapshotBundle.from_json(bundle.to_json())
            self.assertTrue(decoded.verify_integrity())
            self.assertEqual(decoded.bundle_blake3, bundle.bundle_blake3)

            # Tamper rejection on bundle_blake3 and fragment bytes
            dst_db = LanceDbLocalDataset.open_or_create(dst_dir, dimension=32, metric="Cosine")
            tampered = LanceDatasetSnapshotBundle.from_json(bundle.to_json())
            tampered.bundle_blake3 = "0" * 64
            with self.assertRaises(ValueError):
                dst_db.install_snapshot_bundle(tampered)
            self.assertEqual(dst_db.count(), 0)

            tampered_blob = LanceDatasetSnapshotBundle.from_json(bundle.to_json())
            tampered_blob.fragments[0].vector_bytes = b"\x00" + tampered_blob.fragments[0].vector_bytes[1:]
            with self.assertRaises(ValueError):
                dst_db.install_snapshot_bundle(tampered_blob)

            # Chunked HGLR-framed InstallSnapshot transfer + atomic restore
            chunks = build_install_snapshot_chunks(
                bundle,
                term=2,
                leader_id="node-1",
                last_included_index=4,
                last_included_term=2,
                chunk_bytes=512,
            )
            self.assertGreater(len(chunks), 2)

            acc = SnapshotChunkAccumulator(dst_db)
            final_resp = None
            for ch in chunks:
                wire = seal_hglr_frame(ch)
                opened = open_hglr_frame(wire)
                final_resp = acc.apply_chunk(opened)
                self.assertTrue(final_resp["success"], final_resp.get("reason"))

            self.assertIsNotNone(final_resp)
            self.assertEqual(final_resp["last_included_index"], 4)

            # Reopen destination dataset from disk and execute hybrid k-NN search
            reopened = LanceDbLocalDataset.open(dst_dir)
            self.assertEqual(reopened.count(), 2)
            hits = reopened.query(
                query_text="zero_copy_mmap_scan slice from_raw_parts",
                top_k=2,
                partition="ast_opt",
            )
            self.assertEqual(len(hits), 2)
            self.assertEqual(hits[0].path_id, "ast-mmap-zero-copy")
            self.assertAlmostEqual(hits[0].speedup_ratio, 6.4, places=5)

    def test_hglr_frame_and_chunk_tamper_rejection(self) -> None:
        frame = seal_hglr_frame({"hello": "swarm"})
        self.assertEqual(open_hglr_frame(frame), {"hello": "swarm"})
        corrupted = frame[:-1] + bytes([frame[-1] ^ 0xFF])
        with self.assertRaises(ValueError):
            open_hglr_frame(corrupted)

        with tempfile.TemporaryDirectory() as tmp:
            src_db = LanceDbLocalDataset.open_or_create(Path(tmp) / "s", dimension=16)
            src_db.upsert(
                [
                    AstOptimizationVectorRecord(
                        path_id="p1",
                        ast_pattern="x + x",
                        optimization_pass="strength_reduce",
                        speedup_ratio=1.5,
                        embedding=compute_ast_embedding("strength_reduce", 16),
                    )
                ]
            )
            bundle = src_db.export_snapshot_bundle()
            chunks = build_install_snapshot_chunks(bundle, 1, "node-1", 1, 1, chunk_bytes=256)
            # Corrupt last chunk's data so SHA-256 verification catches it
            chunks[-1]["data"][0] ^= 0x55
            dst_db = LanceDbLocalDataset.open_or_create(Path(tmp) / "d", dimension=16)
            acc = SnapshotChunkAccumulator(dst_db)
            resp = None
            for c in chunks:
                resp = acc.apply_chunk(c)
            assert resp is not None
            self.assertFalse(resp["success"])
            self.assertEqual(dst_db.count(), 0)


if __name__ == "__main__":
    unittest.main()
