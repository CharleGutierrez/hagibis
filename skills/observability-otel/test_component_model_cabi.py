#!/usr/bin/env python3
"""
test_component_model_cabi.py

Unit tests and real IPC latency benchmarks for WASI 0.2 Component Model
Canonical ABI Zero-Copy Linear Memory (`component_model_cabi.py`).
"""

import array
import json
import math
import os
import socket
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from component_model_cabi import (
    ARENA_HEADER_STRUCT,
    CABI_ABI_VERSION,
    CABI_ARENA_DATA_START,
    CABI_ARENA_MAGIC,
    CABI_METRIC_COSINE,
    CABI_METRIC_DOT_PRODUCT,
    CABI_OP_COSINE_SIMILARITY,
    CABI_OP_DOT_PRODUCT,
    CABI_OP_NEURAL_ROUTE_COSINE,
    CABI_OP_NEURAL_ROUTE_DOT,
    CABI_OP_RELU_INPLACE,
    CABI_SLICE_STRUCT,
    NEURAL_ROUTE_DESC_MAGIC,
    NEURAL_ROUTE_DESC_STRUCT,
    OTEL_SPAN_FRAME_STRUCT,
    CabiSlice,
    ComponentModelCabiClient,
)


class TestComponentModelCabi(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="hgb_cabi_py_")
        self.arena_path = os.path.join(self.tmpdir.name, "cabi_arena.bin")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_arena_superblock_and_cabi_realloc_free_list(self):
        with ComponentModelCabiClient(path=self.arena_path, capacity_bytes=128 * 1024) as client:
            hdr = client.read_header()
            self.assertEqual(hdr.magic, CABI_ARENA_MAGIC)
            self.assertEqual(hdr.abi_version, CABI_ABI_VERSION)
            self.assertEqual(hdr.bump_cursor, CABI_ARENA_DATA_START)
            self.assertEqual(hdr.free_list_head, 0)
            self.assertEqual(hdr.generation_epoch, 1)

            # 1. Allocate 64-byte aligned blocks via cabi_realloc
            p1 = client.cabi_realloc(0, 0, 64, 128)
            self.assertEqual(p1 % 64, 0)
            self.assertGreaterEqual(p1, CABI_ARENA_DATA_START)

            p2 = client.cabi_realloc(0, 0, 64, 256)
            self.assertEqual(p2 % 64, 0)
            self.assertEqual(p2, p1 + 128)

            # 2. In-place bump frontier growth of p2 (at bump cursor)
            p2_grown = client.cabi_realloc(p2, 256, 64, 512)
            self.assertEqual(p2_grown, p2)

            # 3. Free p1 (non-tail -> pushed onto intrusive free list) and reuse it
            client.cabi_post(p1, 128, 64)
            hdr_after_free = client.read_header()
            self.assertEqual(hdr_after_free.free_list_head, p1)
            self.assertEqual(hdr_after_free.free_count, 1)

            p_reused = client.cabi_realloc(0, 0, 64, 64)
            self.assertEqual(p_reused, p1)

            # 4. Zero-size cabi_realloc returns alignment sentinel per Canonical ABI spec
            self.assertEqual(client.cabi_realloc(0, 0, 16, 0), 16)

            # 5. Invalid alignment and OOM checks
            with self.assertRaises(ValueError):
                client.cabi_realloc(0, 0, 3, 64)
            with self.assertRaises(MemoryError):
                client.cabi_realloc(0, 0, 64, 1024 * 1024)

    def test_zero_copy_memoryview_tensor_and_otel_frame_interop(self):
        with ComponentModelCabiClient(anonymous=True, capacity_bytes=128 * 1024) as client:
            vec_slice = client.lower_f32_slice([1.5, -2.5, 3.0, -4.0], align=64)
            self.assertEqual(vec_slice.ptr % 64, 0)
            self.assertEqual(vec_slice.length, 4)

            handle = client.borrow_tensor_handle(vec_slice, elem_kind="f32")
            self.assertEqual(client.read_header().active_leases, 1)

            # Mutate directly in-place via zero-copy memoryview
            with client.borrow_f32_view(handle.slice) as fmv:
                fmv[1] = 10.25

            with client.borrow_f32_view(vec_slice) as fmv2:
                self.assertAlmostEqual(fmv2[0], 1.5, places=6)
                self.assertAlmostEqual(fmv2[1], 10.25, places=6)
                self.assertAlmostEqual(fmv2[2], 3.0, places=6)
                self.assertAlmostEqual(fmv2[3], -4.0, places=6)

            # Lower and lift OTel frame without JSON serialization
            attrs_bytes = b"route=npu\0tier=local\0"
            frame_ptr = client.lower_otel_frame(
                trace_id_hi=0x1122334455667788,
                trace_id_lo=0x99AABBCCDDEEFF00,
                span_id=0xCAFEBABE00000001,
                parent_span_id=0xCAFEBABE00000000,
                start_unix_ns=1_700_000_000_000_000,
                duration_ns=420_000,
                name="npu.canonical_abi.route",
                attrs=attrs_bytes,
                status_code=1,
                flags=1,
            )
            frame, name, attrs = client.lift_otel_frame(frame_ptr)
            self.assertEqual(frame.trace_id_hi, 0x1122334455667788)
            self.assertEqual(frame.duration_ns, 420_000)
            self.assertEqual(name, "npu.canonical_abi.route")
            self.assertEqual(attrs, attrs_bytes)

            client.release_tensor_handle(handle.handle_id)
            self.assertEqual(client.read_header().active_leases, 0)

            # Resetting increments generation epoch
            hdr_reset = client.reset()
            self.assertEqual(hdr_reset.generation_epoch, 2)
            self.assertEqual(hdr_reset.bump_cursor, CABI_ARENA_DATA_START)

    def test_neural_route_descriptor_cosine_dot_and_tensor_dispatch(self):
        dim = 128
        num_cands = 8
        query = [math.sin(i * 0.07 + 0.1) for i in range(dim)]
        candidates = []
        for r in range(num_cands):
            if r == 5:
                candidates.extend(x * 2.0 for x in query)  # collinear -> cosine ~ 1.0
            else:
                candidates.extend(math.cos(i * 0.11 + r * 1.3) for i in range(dim))

        with ComponentModelCabiClient(path=self.arena_path, capacity_bytes=256 * 1024) as client:
            # 1. Cosine route via NeuralRouteDescriptor
            desc_ptr = client.prepare_neural_route_descriptor(
                query, candidates, num_cands, dim, metric_kind=CABI_METRIC_COSINE
            )
            res_cos = client.route_descriptor_in_place(desc_ptr)
            self.assertEqual(res_cos.best_index, 5)
            self.assertAlmostEqual(res_cos.best_score, 1.0, places=5)
            self.assertEqual(len(res_cos.scores), num_cands)

            # 2. Dot product route via NeuralRouteDescriptor
            desc_dot_ptr = client.prepare_neural_route_descriptor(
                query, candidates, num_cands, dim, metric_kind=CABI_METRIC_DOT_PRODUCT
            )
            res_dot = client.route_descriptor_in_place(desc_dot_ptr)
            expected_dot_5 = sum(x * (2.0 * x) for x in query)
            self.assertEqual(res_dot.best_index, 5)
            self.assertAlmostEqual(res_dot.best_score, expected_dot_5, places=3)

            # 3. `list<(ptr, len)>` tensor dispatch: dot, cosine, in-place ReLU, neural route
            q_sl = client.lower_f32_slice(query, align=64)
            c_sl = client.lower_f32_slice(candidates, align=64)
            o_sl = client.reserve_f32_slice(num_cands, align=64)
            best_sl = client.reserve_f32_slice(2, align=64)

            rc_route = client.dispatch_tensor_slices(
                CABI_OP_NEURAL_ROUTE_COSINE,
                [q_sl, c_sl, o_sl, best_sl],
                param_rows=num_cands,
                param_dim=dim,
            )
            self.assertEqual(rc_route, num_cands)
            with client.borrow_bytes_view(CabiSlice(best_sl.ptr, 8)) as bmv:
                b_idx, b_score = struct.unpack_from("<if", bmv, 0)
            self.assertEqual(b_idx, 5)
            self.assertAlmostEqual(b_score, 1.0, places=5)

            # Dot product dispatch
            a_sl = client.lower_f32_slice([1.0, 2.0, 3.0, 4.0], align=64)
            b_sl = client.lower_f32_slice([2.0, 3.0, 4.0, 5.0], align=64)
            scalar_sl = client.reserve_f32_slice(1, align=64)
            client.dispatch_tensor_slices(CABI_OP_DOT_PRODUCT, [a_sl, b_sl, scalar_sl])
            with client.borrow_f32_view(scalar_sl) as smv:
                self.assertAlmostEqual(smv[0], 40.0, places=5)

            # Cosine dispatch
            client.dispatch_tensor_slices(CABI_OP_COSINE_SIMILARITY, [a_sl, a_sl, scalar_sl])
            with client.borrow_f32_view(scalar_sl) as smv:
                self.assertAlmostEqual(smv[0], 1.0, places=5)

            # In-place ReLU dispatch
            relu_sl = client.lower_f32_slice([-3.5, 2.0, -0.01, 4.25, -9.0, 0.0, 7.5, -1.0, 1.25], align=64)
            client.dispatch_tensor_slices(CABI_OP_RELU_INPLACE, [relu_sl])
            with client.borrow_f32_view(relu_sl) as rmv:
                self.assertEqual([round(x, 4) for x in rmv], [0.0, 2.0, 0.0, 4.25, 0.0, 0.0, 7.5, 0.0, 1.25])

            # 4. If native Mojo symbols are bound, assert parity against Python memoryview fallback
            if client.has_component_abi_mojo:
                with ComponentModelCabiClient(
                    anonymous=True, capacity_bytes=256 * 1024, force_fallback=True
                ) as py_ref:
                    ref_desc = py_ref.prepare_neural_route_descriptor(
                        query, candidates, num_cands, dim, metric_kind=CABI_METRIC_COSINE
                    )
                    ref_res = py_ref.route_descriptor_in_place(ref_desc)
                    self.assertEqual(res_cos.best_index, ref_res.best_index)
                    self.assertAlmostEqual(res_cos.best_score, ref_res.best_score, places=5)

    def test_shared_file_cross_client_rust_compatible_layout(self):
        dim = 64
        num_cands = 4
        query = [1.0 if i == 2 else 0.05 for i in range(dim)]
        candidates = []
        for r in range(num_cands):
            row = [0.05] * dim
            row[r] = 1.0
            candidates.extend(row)

        with ComponentModelCabiClient(path=self.arena_path, capacity_bytes=128 * 1024) as writer:
            desc_ptr = writer.prepare_neural_route_descriptor(
                query, candidates, num_cands, dim, metric_kind=CABI_METRIC_COSINE
            )
            frame_ptr = writer.lower_otel_frame(
                trace_id_hi=101,
                trace_id_lo=202,
                span_id=303,
                parent_span_id=0,
                start_unix_ns=999_000,
                duration_ns=1_250,
                name="shared.mmap.route",
                attrs=b"k=v",
            )

            # Second client attaches to the same POSIX mmap file (same layout as Rust CanonicalLinearArena)
            with ComponentModelCabiClient(path=self.arena_path, attach=True) as reader:
                res = reader.route_descriptor_in_place(desc_ptr)
                self.assertEqual(res.best_index, 2)
                self.assertGreater(res.best_score, 0.99)

                frame, name, attrs = reader.lift_otel_frame(frame_ptr)
                self.assertEqual(frame.span_id, 303)
                self.assertEqual(name, "shared.mmap.route")
                self.assertEqual(attrs, b"k=v")

            # Writer observes updated out_best_idx & out_best_score immediately with zero copy
            fields = writer.read_neural_route_descriptor(desc_ptr)
            self.assertEqual(fields[10], 2)
            self.assertGreater(fields[11], 0.99)

    def test_benchmark_json_copy_ipc_vs_cabi_zerocopy(self):
        dim = 128
        num_cands = 16
        iterations = 120

        query_list = [math.sin(i * 0.05) for i in range(dim)]
        cands_nested = [[math.cos(i * 0.03 + r * 0.7) for i in range(dim)] for r in range(num_cands)]
        cands_flat = [v for row in cands_nested for v in row]

        query_arr = array.array("f", query_list)
        cands_arr = array.array("f", cands_flat)

        # Baseline 1: Serialized JSON + socketpair byte-copy IPC + deserialization
        sock_a, sock_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            def recv_exact(sock, n):
                chunks = []
                rem = n
                while rem > 0:
                    d = sock.recv(rem)
                    if not d:
                        raise EOFError("socket closed")
                    chunks.append(d)
                    rem -= len(d)
                return b"".join(chunks)

            t0 = time.perf_counter()
            json_best = -1
            for _ in range(iterations):
                wire = json.dumps({"query": query_list, "candidates": cands_nested}).encode("utf-8")
                sock_a.sendall(struct.pack("<I", len(wire)) + wire)

                msg_len = struct.unpack("<I", recv_exact(sock_b, 4))[0]
                req = json.loads(recv_exact(sock_b, msg_len).decode("utf-8"))
                q = req["query"]
                cs = req["candidates"]
                qn = math.sqrt(sum(x * x for x in q))
                best_i, best_s = -1, -1e30
                for idx, row in enumerate(cs):
                    dot = sum(q[k] * row[k] for k in range(dim))
                    rn = math.sqrt(sum(x * x for x in row))
                    s = dot / (qn * rn) if (qn * rn) > 1e-12 else 0.0
                    if s > best_s:
                        best_s, best_i = s, idx
                resp = json.dumps({"best_idx": best_i, "best_score": best_s}).encode("utf-8")
                sock_b.sendall(struct.pack("<I", len(resp)) + resp)

                resp_len = struct.unpack("<I", recv_exact(sock_a, 4))[0]
                out = json.loads(recv_exact(sock_a, resp_len).decode("utf-8"))
                json_best = out["best_idx"]
            json_elapsed = time.perf_counter() - t0
        finally:
            sock_a.close()
            sock_b.close()

        # Benchmark 2: Pure WASI 0.2 Canonical ABI zero-copy mmap arena routing
        with ComponentModelCabiClient(path=self.arena_path, capacity_bytes=256 * 1024) as client:
            desc_ptr = client.prepare_neural_route_descriptor(
                query_arr, cands_arr, num_cands, dim, metric_kind=CABI_METRIC_COSINE
            )
            fields = client.read_neural_route_descriptor(desc_ptr)
            q_slice = CabiSlice(fields[2], fields[3])

            t1 = time.perf_counter()
            cabi_best = -1
            for it in range(iterations):
                # In-place zero-copy query update via direct memoryview + in-place routing
                with client.borrow_f32_view(q_slice) as qmv:
                    qmv[0] = query_arr[0] + (1e-6 if (it & 1) else 0.0)
                res = client.route_descriptor_in_place(desc_ptr)
                cabi_best = res.best_index
            cabi_elapsed = time.perf_counter() - t1

        json_us = (json_elapsed / iterations) * 1e6
        cabi_us = (cabi_elapsed / iterations) * 1e6
        speedup = json_us / max(cabi_us, 1e-9)
        print(
            f"\n[BENCH] JSON+Copy IPC: {json_us:.2f} us/op | "
            f"WASI 0.2 Canonical ABI Zero-Copy ({client.backend_mode}): {cabi_us:.2f} us/op "
            f"(speedup: {speedup:.2f}x)"
        )
        self.assertEqual(json_best, cabi_best)
        self.assertGreater(speedup, 1.5)

    def test_bounds_error_handling_and_dot_dispatch(self):
        with ComponentModelCabiClient(path=self.arena_path, capacity_bytes=65536) as client:
            base_addr = client.buffer_address()
            self.assertNotEqual(base_addr, 0)

            # Dot-product routing via dispatch_tensor_slices
            q = [1.0, 2.0, 3.0, 4.0]
            cands = [
                1.0, 0.0, 0.0, 0.0,
                0.0, 2.0, 0.0, 3.0,
                4.0, 3.0, 2.0, 1.0,
            ]
            q_sl = client.lower_f32_slice(q, align=64)
            c_sl = client.lower_f32_slice(cands, align=64)
            o_sl = client.reserve_f32_slice(3, align=64)
            best_sl = client.reserve_f32_slice(2, align=64)
            rc = client.dispatch_tensor_slices(
                CABI_OP_NEURAL_ROUTE_DOT,
                [q_sl, c_sl, o_sl, best_sl],
                param_rows=3,
                param_dim=4,
            )
            self.assertEqual(rc, 3)
            with client.borrow_bytes_view(CabiSlice(best_sl.ptr, 8)) as bmv:
                b_idx, b_score = struct.unpack_from("<if", bmv, 0)
            self.assertEqual(b_idx, 2)
            self.assertAlmostEqual(b_score, 20.0, places=5)

            # Bounds / alignment / invalid handle rejections
            with self.assertRaises(MemoryError):
                client.cabi_post(128, 32, 4)
            with self.assertRaises(ValueError):
                with client.borrow_f32_view(CabiSlice(4097, 2)):
                    pass
            with self.assertRaises(MemoryError):
                with client.borrow_f32_view(CabiSlice(65532, 4)):
                    pass
            with self.assertRaises(ValueError):
                client.borrow_tensor_handle(q_sl, elem_kind="complex128")
            with self.assertRaises(ValueError):
                client.lift_otel_frame(4097)


if __name__ == "__main__":
    unittest.main()
