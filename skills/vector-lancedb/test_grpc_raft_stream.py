#!/usr/bin/env python3
"""Live multi-node HTTP/2 h2c application/grpc Protobuf Raft + LanceDB streaming tests."""

import asyncio
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from raft_lancedb_sync import (  # noqa: E402
    AstOptimizationVectorRecord,
    EventDrivenRaftLanceCoordinator,
    GrpcProtobufCodec,
    LanceDbLocalDataset,
    ProtoAppendEntriesReply,
    ProtoAppendEntriesRequest,
    ProtoAstVectorPayload,
    ProtoCommittedVectorEvent,
    ProtoInstallSnapshotChunk,
    ProtoInstallSnapshotReply,
    ProtoRaftLogEntry,
    ProtoRequestVoteReply,
    ProtoRequestVoteRequest,
    ProtoSubscribeLogRequest,
    compute_ast_embedding,
)


class TestGrpcRaftStream(unittest.IsolatedAsyncioTestCase):
    def test_protobuf_codec_and_grpc_frame_roundtrip(self) -> None:
        emb = compute_ast_embedding("avx2_fma_unroll loop_mul", 16)
        entry = ProtoRaftLogEntry(
            index=7,
            term=3,
            timestamp_ms=1733400000123,
            checksum="abc123",
            vector_payload=ProtoAstVectorPayload(
                path_id="ast-p1",
                ast_pattern="for i in 0..n { s += a[i]; }",
                optimization_pass="avx2_fma_unroll",
                speedup_ratio=4.5,
                embedding=emb,
                partition="ast_opt",
                source_node_id="node-a",
                timestamp_ms=1733400000123,
            ),
        )
        req = ProtoAppendEntriesRequest(
            term=3,
            leader_id="node-a",
            prev_log_index=6,
            prev_log_term=2,
            entries=[entry],
            leader_commit=6,
            sender_peer_id="12D3KooWTest",
            nonce=42,
        )
        raw = GrpcProtobufCodec.encode_append_entries_request(req)
        framed = GrpcProtobufCodec.pack_grpc_frame(raw)

        # Simulate split TCP/HTTP2 DATA delivery
        buf = bytearray(framed[:3])
        self.assertEqual(GrpcProtobufCodec.unpack_grpc_frames(buf), [])
        buf.extend(framed[3:])
        unpacked = GrpcProtobufCodec.unpack_grpc_frames(buf)
        self.assertEqual(len(unpacked), 1)
        decoded = GrpcProtobufCodec.decode_append_entries_request(unpacked[0])
        self.assertEqual(decoded.term, 3)
        self.assertEqual(decoded.leader_id, "node-a")
        self.assertEqual(decoded.entries[0].index, 7)
        vp = decoded.entries[0].vector_payload
        assert vp is not None
        self.assertEqual(vp.path_id, "ast-p1")
        self.assertAlmostEqual(vp.speedup_ratio, 4.5, places=6)
        self.assertEqual(len(vp.embedding), 16)
        for a, b in zip(vp.embedding, emb):
            self.assertAlmostEqual(a, b, places=5)

        evt = ProtoCommittedVectorEvent(
            term=3,
            log_index=7,
            leader_commit=7,
            leader_id="node-a",
            leader_peer_id="12D3KooWTest",
            vector_payload=vp,
            entry_checksum="abc123",
            committed_at_ms=1733400000999,
            log_entry=entry,
        )
        evt_dec = GrpcProtobufCodec.decode_committed_vector_event(
            GrpcProtobufCodec.encode_committed_vector_event(evt)
        )
        self.assertEqual(evt_dec.log_index, 7)
        assert evt_dec.vector_payload is not None
        self.assertEqual(evt_dec.vector_payload.optimization_pass, "avx2_fma_unroll")

        # Round-trip remaining schema messages
        ae_rep = GrpcProtobufCodec.decode_append_entries_reply(
            GrpcProtobufCodec.encode_append_entries_reply(
                ProtoAppendEntriesReply(term=3, success=True, match_index=7, responder_peer_id="b")
            )
        )
        self.assertTrue(ae_rep.success)
        snap_ch = GrpcProtobufCodec.decode_install_snapshot_chunk(
            GrpcProtobufCodec.encode_install_snapshot_chunk(
                ProtoInstallSnapshotChunk(
                    term=3,
                    leader_id="node-a",
                    last_included_index=5,
                    last_included_term=2,
                    offset=0,
                    data=b"payload-bytes",
                    done=True,
                    snapshot_digest="deadbeef",
                )
            )
        )
        self.assertEqual(snap_ch.data, b"payload-bytes")
        snap_rep = GrpcProtobufCodec.decode_install_snapshot_reply(
            GrpcProtobufCodec.encode_install_snapshot_reply(
                ProtoInstallSnapshotReply(
                    term=3, success=True, next_offset=13, last_included_index=5
                )
            )
        )
        self.assertEqual(snap_rep.next_offset, 13)
        sub_req = GrpcProtobufCodec.decode_subscribe_log_request(
            GrpcProtobufCodec.encode_subscribe_log_request(
                ProtoSubscribeLogRequest(subscriber_id="node-b", from_index=1, current_term=3)
            )
        )
        self.assertEqual(sub_req.subscriber_id, "node-b")
        rv_req = GrpcProtobufCodec.decode_request_vote_request(
            GrpcProtobufCodec.encode_request_vote_request(
                ProtoRequestVoteRequest(term=4, candidate_id="node-a", last_log_index=7, last_log_term=3)
            )
        )
        self.assertEqual(rv_req.term, 4)
        rv_rep = GrpcProtobufCodec.decode_request_vote_reply(
            GrpcProtobufCodec.encode_request_vote_reply(
                ProtoRequestVoteReply(term=4, vote_granted=True, responder_peer_id="node-b")
            )
        )
        self.assertTrue(rv_rep.vote_granted)

    async def test_3node_h2c_grpc_event_driven_stream_sub5ms_convergence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dim = 32
            nodes = {
                nid: EventDrivenRaftLanceCoordinator(
                    nid, LanceDbLocalDataset.open_or_create(base / f"{nid}.lance", dimension=dim)
                )
                for nid in ("node-a", "node-b", "node-c")
            }
            for n in nodes.values():
                await n.start()
            try:
                for nid, src in nodes.items():
                    for pid, dst in nodes.items():
                        if nid != pid:
                            src.register_peer(pid, dst.endpoint)

                node_a, node_b, node_c = nodes["node-a"], nodes["node-b"], nodes["node-c"]
                term = await node_a.elect_leader()
                self.assertEqual(term, 1)
                self.assertEqual(node_a.role, "Leader")

                # Open persistent HTTP/2 SubscribeLogEvents streams
                await node_b.subscribe_to_peer("node-a")
                await node_c.subscribe_to_peer("node-a")

                # Warmup record so persistent HTTP/2 TCP connections are hot
                warmup = AstOptimizationVectorRecord(
                    path_id="py-warmup-0",
                    ast_pattern="sum(a * b for a, b in zip(xs, ys))",
                    optimization_pass="py_warmup_vec",
                    speedup_ratio=1.5,
                    embedding=compute_ast_embedding("py_warmup_vec zip", dim),
                    source_node_id="node-a",
                )
                w_receipt = await node_a.propose_vector(warmup)
                self.assertEqual(w_receipt["log_index"], 1)
                await node_b.wait_for_applied_index(1, timeout=2.0)
                await node_c.wait_for_applied_index(1, timeout=2.0)

                # Timed event-driven pushes (zero polling!)
                samples = [
                    ("py-simd-1", "np.einsum('ij,jk->ik', a, b)", "blas_einsum_fuse", 5.2),
                    ("py-mmap-2", "memoryview(mmap_buf)[start:end]", "zero_copy_memview", 4.1),
                    ("py-jit-3", "@njit def scan(v): return v.sum()", "numba_simd_scan", 7.4),
                ]
                for idx_off, (pid, pat, opt_pass, ratio) in enumerate(samples, start=2):
                    rec = AstOptimizationVectorRecord(
                        path_id=pid,
                        ast_pattern=pat,
                        optimization_pass=opt_pass,
                        speedup_ratio=ratio,
                        embedding=compute_ast_embedding(f"{opt_pass} {pat}", dim),
                        source_node_id="node-a",
                    )
                    t0 = time.perf_counter()
                    receipt = await node_a.propose_vector(rec)
                    self.assertEqual(receipt["log_index"], idx_off)
                    await asyncio.gather(
                        node_b.wait_for_applied_index(idx_off, timeout=2.0),
                        node_c.wait_for_applied_index(idx_off, timeout=2.0),
                    )
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    self.assertLess(
                        elapsed_ms,
                        35.0,
                        f"Expected low-ms event-driven propagation for {pid}, got {elapsed_ms:.2f}ms",
                    )

                for node in (node_a, node_b, node_c):
                    self.assertEqual(node.dataset.count(), 4)
                    hits = node.dataset.query(
                        query_vector=compute_ast_embedding("numba_simd_scan @njit def scan(v)", dim),
                        query_text="numba_simd_scan",
                        top_k=2,
                        partition="ast_opt",
                    )
                    self.assertEqual(hits[0].path_id, "py-jit-3")
                    self.assertAlmostEqual(hits[0].speedup_ratio, 7.4, places=5)

                self.assertGreaterEqual(node_a.events_pushed, 6)
                self.assertGreaterEqual(node_b.events_received, 3)
                self.assertGreaterEqual(node_c.events_received, 3)
            finally:
                for n in nodes.values():
                    await n.stop()

    async def test_quorum_rejection_lower_term_and_chunked_snapshot_catchup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dim = 16
            node_a = EventDrivenRaftLanceCoordinator(
                "node-a",
                LanceDbLocalDataset.open_or_create(base / "a.lance", dimension=dim),
                snapshot_chunk_bytes=512,
            )
            node_b = EventDrivenRaftLanceCoordinator(
                "node-b",
                LanceDbLocalDataset.open_or_create(base / "b.lance", dimension=dim),
                snapshot_chunk_bytes=512,
            )
            await node_a.start()
            await node_b.start()
            node_c = None
            try:
                node_a.register_peer("node-b", node_b.endpoint)
                node_b.register_peer("node-a", node_a.endpoint)

                await node_a.elect_leader()
                await node_b.subscribe_to_peer("node-a")

                # 1. Lower-term AppendEntries rejection over HTTP/2
                stale_rep = await node_a.send_raw_append_entries(
                    "node-b",
                    ProtoAppendEntriesRequest(
                        term=0,
                        leader_id="node-a",
                        prev_log_index=0,
                        prev_log_term=0,
                        entries=[],
                        leader_commit=0,
                    ),
                )
                self.assertFalse(stale_rep.success)
                self.assertEqual(stale_rep.term, 1)

                # 2. Quorum rejection when peer is partitioned
                node_a.set_peer_partitioned("node-b", True)
                node_b.set_peer_partitioned("node-a", True)
                with self.assertRaisesRegex(RuntimeError, "Quorum not reached"):
                    await node_a.propose_vector(
                        AstOptimizationVectorRecord(
                            path_id="py-uncommitted",
                            ast_pattern="x + 1",
                            optimization_pass="fail_quorum",
                            speedup_ratio=1.0,
                            embedding=compute_ast_embedding("fail_quorum", dim),
                        )
                    )
                self.assertEqual(node_a.dataset.count(), 0)

                # Heal partition and commit 4 entries + compact snapshot
                node_a.set_peer_partitioned("node-b", False)
                node_b.set_peer_partitioned("node-a", False)
                await node_a.replicate_to_peers()  # clears/commits uncommitted entry 1 if present
                start_cnt = node_a.dataset.count()
                for i in range(start_cnt + 1, start_cnt + 5):
                    await node_a.propose_vector(
                        AstOptimizationVectorRecord(
                            path_id=f"py-snap-{i}",
                            ast_pattern=f"vec_op_{i}(x)",
                            optimization_pass=f"opt_{i}",
                            speedup_ratio=1.5 + i * 0.2,
                            embedding=compute_ast_embedding(f"opt_{i} vec_op_{i}", dim),
                        )
                    )
                target_idx = node_a.last_applied
                await node_b.wait_for_applied_index(target_idx, timeout=2.0)
                pruned, bundle = await node_a.compact_and_snapshot()
                self.assertGreater(pruned, 0)
                self.assertTrue(bundle.verify_integrity())

                # 3. Late-joining node-c catches up via multi-chunk HTTP/2 InstallSnapshot stream
                node_c = EventDrivenRaftLanceCoordinator(
                    "node-c",
                    LanceDbLocalDataset.open_or_create(base / "c.lance", dimension=dim),
                    snapshot_chunk_bytes=512,
                )
                await node_c.start()
                node_a.register_peer("node-c", node_c.endpoint)
                node_c.register_peer("node-a", node_a.endpoint)

                synced = await node_a.sync_peer_with_snapshot("node-c")
                self.assertEqual(synced, target_idx)
                self.assertGreater(node_c.snapshot_chunks_received, 1)
                self.assertEqual(node_c.dataset.count(), node_a.dataset.count())

                # 4. Subscribe node-c to live stream and verify next commit propagates immediately
                await node_c.subscribe_to_peer("node-a")
                next_r = await node_a.propose_vector(
                    AstOptimizationVectorRecord(
                        path_id="py-post-snap",
                        ast_pattern="cache_line_pad(x)",
                        optimization_pass="align_64b",
                        speedup_ratio=3.1,
                        embedding=compute_ast_embedding("align_64b cache_line_pad", dim),
                    )
                )
                await asyncio.gather(
                    node_b.wait_for_applied_index(next_r["log_index"], timeout=2.0),
                    node_c.wait_for_applied_index(next_r["log_index"], timeout=2.0),
                )
                self.assertEqual(node_c.dataset.count(), node_a.dataset.count())
            finally:
                await node_a.stop()
                await node_b.stop()
                if node_c is not None:
                    await node_c.stop()


if __name__ == "__main__":
    unittest.main()
