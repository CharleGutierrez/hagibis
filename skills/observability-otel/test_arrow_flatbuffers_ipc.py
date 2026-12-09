#!/usr/bin/env python3
"""
test_arrow_flatbuffers_ipc.py

Comprehensive tests and benchmarks for zero-copy Apache Arrow C Data Interface,
Apache Arrow IPC encapsulated streaming, FlatBuffers ("HGBF") verification,
POSIX `MAP_SHARED` `mmap` cross-process reads, and live Python <-> Mojo FFI.
"""

import ctypes
import json
import math
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from arrow_flatbuffers_ipc import (  # noqa: E402
    ARROW_FLAG_NULLABLE,
    ARROW_IPC_ALIGNMENT,
    ARROW_IPC_CONTINUATION_TOKEN,
    ARROW_IPC_EOS_MARKER,
    ArrowArray,
    ArrowIpcFieldSpec,
    ArrowSchema,
    AstVectorEnvelope,
    FlatBufferVerificationError,
    FlatBufferVerifier,
    HGB_FLATBUF_FILE_IDENTIFIER,
    MojoArrowIpcBridge,
    PosixMmapArrowIpcRegion,
    TelemetryFrame,
    TensorWeightFrame,
    build_arrow_ipc_stream,
    build_ast_vector_envelope,
    build_ast_vector_envelope_negative_soffset,
    build_telemetry_frame,
    build_tensor_weight_frame,
    make_arrow_array_from_buffer_addrs,
    make_arrow_f32_array_from_values,
    make_arrow_fixed_size_list_f32,
    make_arrow_i8_array_from_values,
    make_arrow_u8_array_from_bytes,
    make_arrow_schema,
    parse_arrow_ipc_stream_metadata,
    release_arrow_array,
    release_arrow_schema,
    verify_and_read_ast_vector_envelope,
    verify_and_read_telemetry_frame,
    verify_and_read_tensor_weight_frame,
)


def _py_cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na * nb <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


class TestArrowFlatbuffersIpc(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="hgb_arrow_fb_py_")
        self.mojo = MojoArrowIpcBridge()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_01_arrow_c_data_abi_layout_and_release_callbacks(self):
        self.assertEqual(ctypes.sizeof(ArrowSchema), 72)
        self.assertEqual(ctypes.sizeof(ArrowArray), 80)

        # Verify exact C ABI field offsets
        self.assertEqual(ArrowSchema.format.offset, 0)
        self.assertEqual(ArrowSchema.name.offset, 8)
        self.assertEqual(ArrowSchema.metadata.offset, 16)
        self.assertEqual(ArrowSchema.flags.offset, 24)
        self.assertEqual(ArrowSchema.n_children.offset, 32)
        self.assertEqual(ArrowSchema.children.offset, 40)
        self.assertEqual(ArrowSchema.dictionary.offset, 48)
        self.assertEqual(ArrowSchema.release.offset, 56)
        self.assertEqual(ArrowSchema.private_data.offset, 64)

        self.assertEqual(ArrowArray.length.offset, 0)
        self.assertEqual(ArrowArray.null_count.offset, 8)
        self.assertEqual(ArrowArray.offset.offset, 16)
        self.assertEqual(ArrowArray.n_buffers.offset, 24)
        self.assertEqual(ArrowArray.n_children.offset, 32)
        self.assertEqual(ArrowArray.buffers.offset, 40)
        self.assertEqual(ArrowArray.children.offset, 48)
        self.assertEqual(ArrowArray.dictionary.offset, 56)
        self.assertEqual(ArrowArray.release.offset, 64)
        self.assertEqual(ArrowArray.private_data.offset, 72)

        s_bytes, a_bytes = self.mojo.abi_sizes()
        self.assertEqual(s_bytes, ctypes.sizeof(ArrowSchema))
        self.assertEqual(a_bytes, ctypes.sizeof(ArrowArray))

        child_schema = make_arrow_schema("f", "item", flags=0)
        parent_schema = make_arrow_schema(
            "+w:128", "embedding", flags=ARROW_FLAG_NULLABLE, children=[child_schema]
        )
        self.assertTrue(bool(parent_schema.release))
        self.assertTrue(bool(child_schema.release))
        release_arrow_schema(parent_schema)
        self.assertFalse(bool(parent_schema.release))
        self.assertFalse(bool(child_schema.release))

        arr = make_arrow_fixed_size_list_f32([1.0, 2.0, 3.0, 4.0], num_rows=1, dim=4)
        self.assertTrue(bool(arr.release))
        release_arrow_array(arr)
        self.assertFalse(bool(arr.release))

    def test_02_python_to_mojo_arrow_cosine_batch_and_validation(self):
        dim = 16
        num_rows = 5
        query = [math.sin(i * 0.25 + 0.1) for i in range(dim)]
        keys = [math.cos((r * dim + i) * 0.17) for r in range(num_rows) for i in range(dim)]
        expected = [_py_cosine(query, keys[r * dim : (r + 1) * dim]) for r in range(num_rows)]

        # Case A: Flat Float32 ArrowArray
        q_arr = make_arrow_f32_array_from_values(query)
        k_arr = make_arrow_f32_array_from_values(keys)
        try:
            scores = self.mojo.arrow_cosine_batch(q_arr, k_arr, num_rows, dim)
            self.assertEqual(len(scores), num_rows)
            for got, exp in zip(scores, expected):
                self.assertAlmostEqual(got, exp, places=5)
        finally:
            release_arrow_array(q_arr)
            release_arrow_array(k_arr)

        # Case B: FixedSizeList<Float32, dim> ArrowArray with non-zero parent offset slicing
        padded_keys = [999.0] * dim + keys
        k_list_arr = make_arrow_fixed_size_list_f32(
            padded_keys, num_rows=num_rows + 1, dim=dim, parent_offset=1
        )
        q_list_arr = make_arrow_fixed_size_list_f32(query, num_rows=1, dim=dim)
        try:
            scores = self.mojo.arrow_cosine_batch(q_list_arr, k_list_arr, num_rows, dim)
            for got, exp in zip(scores, expected):
                self.assertAlmostEqual(got, exp, places=5)
        finally:
            release_arrow_array(q_list_arr)
            release_arrow_array(k_list_arr)

        # Case C: Validation errors (null_count > 0, null_count == -1 with 0-bit in bitmap, short length)
        q_ok = make_arrow_f32_array_from_values(query)
        k_bad_null = make_arrow_f32_array_from_values(keys)
        k_bad_null.null_count = 1
        with self.assertRaises(RuntimeError):
            self.mojo.arrow_cosine_batch(q_ok, k_bad_null, num_rows, dim)
        release_arrow_array(k_bad_null)

        # Unknown null_count (-1) with a real Arrow validity bitmap marking index 2 as null
        bitmap = bytearray([0xFF] * ((num_rows * dim + 7) // 8))
        bitmap[0] &= ~(1 << 2)
        b_arr = (ctypes.c_uint8 * len(bitmap)).from_buffer(bitmap)
        k_bmp_raw = make_arrow_f32_array_from_values(keys)
        k_bmp = make_arrow_array_from_buffer_addrs(
            length=num_rows * dim,
            buffer_addrs=[ctypes.addressof(b_arr), k_bmp_raw.buffers[1]],
            null_count=-1,
            keep_alive=(b_arr, k_bmp_raw),
        )
        with self.assertRaises(RuntimeError):
            self.mojo.arrow_cosine_batch(q_ok, k_bmp, num_rows, dim)
        release_arrow_array(k_bmp)

        k_short = make_arrow_f32_array_from_values(keys[: dim * 2])
        with self.assertRaises(RuntimeError):
            self.mojo.arrow_cosine_batch(q_ok, k_short, num_rows, dim)
        release_arrow_array(k_short)
        release_arrow_array(q_ok)

    def test_03_python_to_mojo_arrow_int8_dequant_dot(self):
        n = 19  # tests 8-wide SIMD + tail elements
        weights = [((i * 17) % 120) - 60 for i in range(n)]
        scales = [0.05 + (i % 5) * 0.01 for i in range(n)]
        inputs = [math.sin(i * 0.4) * 2.0 for i in range(n)]
        expected = sum(float(w) * s * x for w, s, x in zip(weights, scales, inputs))

        w_arr = make_arrow_i8_array_from_values(weights)
        try:
            got = self.mojo.arrow_int8_dequant_dot(w_arr, scales, inputs, n)
            self.assertAlmostEqual(got, expected, places=4)
        finally:
            release_arrow_array(w_arr)

        # FixedSizeList<Int8, 8> per-row scales path
        rows, cols = 2, 8
        row_weights = [i - 7 for i in range(rows * cols)]
        row_scales = [0.125, -0.25]
        row_inputs = [0.5 + 0.1 * i for i in range(rows * cols)]
        exp_row = (
            row_scales[0] * sum(row_weights[j] * row_inputs[j] for j in range(cols))
            + row_scales[1] * sum(row_weights[cols + j] * row_inputs[cols + j] for j in range(cols))
        )
        import array as py_array

        raw_i8 = py_array.array("b", row_weights)
        w_addr, _ = raw_i8.buffer_info()
        child = make_arrow_array_from_buffer_addrs(
            length=rows * cols, buffer_addrs=[0, w_addr], keep_alive=raw_i8
        )
        parent = make_arrow_array_from_buffer_addrs(
            length=rows, buffer_addrs=[0], children=[child], keep_alive=child
        )
        try:
            got_row = self.mojo.arrow_int8_dequant_dot(parent, row_scales, row_inputs, rows * cols)
            self.assertAlmostEqual(got_row, exp_row, places=4)
        finally:
            release_arrow_array(parent)

    def test_04_flatbuffers_hgbf_envelopes_positive_negative_soffset_and_corruption(self):
        vec = [float(i) * 0.5 - 3.25 for i in range(21)]
        env = AstVectorEnvelope(
            symbol_name="hgb_core::AstNodeEx",
            file_path="crates/hgb-core/src/arrow_flatbuffers_ipc.rs",
            dim=7,
            num_vectors=3,
            vectors=vec,
            flags=0xCAFEBABE,
            timestamp_ns=1700000123456,
        )
        fb_env = build_ast_vector_envelope(env)
        self.assertEqual(fb_env[4:8], HGB_FLATBUF_FILE_IDENTIFIER)

        read_env, mv_f32 = verify_and_read_ast_vector_envelope(fb_env)
        self.assertEqual(read_env.symbol_name, env.symbol_name)
        self.assertEqual(read_env.file_path, env.file_path)
        self.assertEqual(read_env.dim, 7)
        self.assertEqual(read_env.num_vectors, 3)
        self.assertEqual(read_env.flags, 0xCAFEBABE)
        self.assertEqual(read_env.timestamp_ns, 1700000123456)
        self.assertIsNotNone(mv_f32)
        self.assertEqual(mv_f32.format, "f")
        for a, b in zip(mv_f32, vec):
            self.assertAlmostEqual(a, b, places=6)
        mv_f32.release()

        # Mojo verifies & sums positive-soffset FlatBuffer
        cnt, mojo_sum = self.mojo.flatbuf_verify_and_sum_f32_mmap(fb_env)
        self.assertEqual(cnt, len(vec))
        self.assertAlmostEqual(mojo_sum, sum(vec), places=4)

        # Negative i32 vtable soffset (vtable placed AFTER table) verified by BOTH Python & Mojo
        fb_neg = build_ast_vector_envelope_negative_soffset(env)
        root_off = struct.unpack_from("<I", fb_neg, 0)[0]
        neg_soff = struct.unpack_from("<i", fb_neg, root_off)[0]
        self.assertLess(neg_soff, 0)
        read_neg, mv_neg = verify_and_read_ast_vector_envelope(fb_neg)
        self.assertEqual(read_neg.symbol_name, env.symbol_name)
        mv_neg.release()
        cnt_neg, sum_neg = self.mojo.flatbuf_verify_and_sum_f32_mmap(fb_neg)
        self.assertEqual(cnt_neg, len(vec))
        self.assertAlmostEqual(sum_neg, sum(vec), places=4)

        # TensorWeightFrame & TelemetryFrame verification + Mojo vector sum
        tw = TensorWeightFrame(
            layer_name="router.layer0",
            rows=2,
            cols=4,
            weights_i8=[-12, 0, 55, 127, -128, 3, 9, -1],
            scales_f32=[0.25, 0.75],
            checksum=0x123456789ABCDEF0,
            quant_mode=2,
        )
        fb_tw = build_tensor_weight_frame(tw)
        got_tw, mv_w, mv_s = verify_and_read_tensor_weight_frame(fb_tw)
        self.assertEqual(got_tw.layer_name, "router.layer0")
        self.assertEqual(list(mv_w), tw.weights_i8)
        mv_w.release()
        mv_s.release()
        cnt_tw, sum_tw = self.mojo.flatbuf_verify_and_sum_f32_mmap(fb_tw)
        self.assertEqual(cnt_tw, 2)
        self.assertAlmostEqual(sum_tw, 1.0, places=5)

        tf = TelemetryFrame(
            span_name="arrow.ipc.dispatch",
            trace_id_hi=0x1122334455667788,
            trace_id_lo=0x99AABBCCDDEEFF00,
            timestamp_ns=999999999,
            metrics_f32=[1.5, 2.5, 3.5, 4.5, 5.5],
            status_code=200,
            service_name="hgb-daemon",
        )
        fb_tf = build_telemetry_frame(tf)
        got_tf, mv_m = verify_and_read_telemetry_frame(fb_tf)
        self.assertEqual(got_tf.span_name, "arrow.ipc.dispatch")
        self.assertEqual(got_tf.service_name, "hgb-daemon")
        mv_m.release()
        cnt_tf, sum_tf = self.mojo.flatbuf_verify_and_sum_f32_mmap(fb_tf)
        self.assertEqual(cnt_tf, 5)
        self.assertAlmostEqual(sum_tf, 17.5, places=5)

        # Truncation & corruption rejection in BOTH Python FlatBufferVerifier and Mojo
        # 1. Truncated buffer
        for trunc_len in (0, 4, 11, len(fb_env) - 5, len(fb_env) - 1):
            with self.assertRaises(FlatBufferVerificationError):
                verify_and_read_ast_vector_envelope(fb_env[:trunc_len])
            with self.assertRaises(FlatBufferVerificationError):
                self.mojo.flatbuf_verify_and_sum_f32_mmap(fb_env[:trunc_len])

        # 2. Wrong file identifier
        bad_id = bytearray(fb_env)
        bad_id[4:8] = b"NOPE"
        with self.assertRaises(FlatBufferVerificationError):
            verify_and_read_ast_vector_envelope(bad_id)
        with self.assertRaises(FlatBufferVerificationError):
            self.mojo.flatbuf_verify_and_sum_f32_mmap(bad_id)

        # 3. Zero vtable soffset
        bad_soff = bytearray(fb_env)
        struct.pack_into("<i", bad_soff, root_off, 0)
        with self.assertRaises(FlatBufferVerificationError):
            verify_and_read_ast_vector_envelope(bad_soff)
        with self.assertRaises(FlatBufferVerificationError):
            self.mojo.flatbuf_verify_and_sum_f32_mmap(bad_soff)

        # 4. Overlapping vtable & table
        bad_overlap = bytearray(fb_env)
        struct.pack_into("<i", bad_overlap, root_off, -2)
        with self.assertRaises(FlatBufferVerificationError):
            verify_and_read_ast_vector_envelope(bad_overlap)
        with self.assertRaises(FlatBufferVerificationError):
            self.mojo.flatbuf_verify_and_sum_f32_mmap(bad_overlap)

        # 5. Corrupted vector length beyond EOF
        bad_vec_len = bytearray(fb_env)
        vt_pos = root_off - struct.unpack_from("<i", fb_env, root_off)[0]
        vec_field_rel = struct.unpack_from("<H", fb_env, vt_pos + 12)[0]
        field_pos = root_off + vec_field_rel
        vec_pos = field_pos + struct.unpack_from("<I", fb_env, field_pos)[0]
        struct.pack_into("<I", bad_vec_len, vec_pos, 999999)
        with self.assertRaises(FlatBufferVerificationError):
            verify_and_read_ast_vector_envelope(bad_vec_len)
        with self.assertRaises(FlatBufferVerificationError):
            self.mojo.flatbuf_verify_and_sum_f32_mmap(bad_vec_len)

        # 6. Corrupted string missing trailing NUL byte
        bad_str = bytearray(fb_env)
        str_field_rel = struct.unpack_from("<H", fb_env, vt_pos + 4)[0]
        s_field_pos = root_off + str_field_rel
        s_pos = s_field_pos + struct.unpack_from("<I", fb_env, s_field_pos)[0]
        s_len = struct.unpack_from("<I", fb_env, s_pos)[0]
        bad_str[s_pos + 4 + s_len] = 0x41  # overwrite NUL with 'A'
        with self.assertRaises(FlatBufferVerificationError):
            verify_and_read_ast_vector_envelope(bad_str)

    def test_05_posix_mmap_arrow_ipc_stream_cross_process_and_mojo_zerocopy(self):
        dim = 8
        num_rows = 4
        embeddings = [math.sin(r * 0.7 + c * 0.3) for r in range(num_rows) for c in range(dim)]
        weights = [(r * 13 + c * 7) % 100 - 50 for r in range(num_rows) for c in range(dim)]
        ids = [101, 202, 303, 404]
        symbols = ["fn_alpha", "struct_beta", "impl_gamma", "mod_delta"]

        fields = [
            ArrowIpcFieldSpec("ast_embedding", "fixed_list_f32", list_size=dim),
            ArrowIpcFieldSpec("quant_weight", "fixed_list_i8", list_size=dim),
            ArrowIpcFieldSpec("node_id", "u32"),
            ArrowIpcFieldSpec("symbol_name", "utf8"),
        ]
        ipc_stream = build_arrow_ipc_stream(
            fields, [embeddings, weights, ids, symbols], num_rows
        )
        self.assertTrue(ipc_stream.startswith(ARROW_IPC_CONTINUATION_TOKEN))
        self.assertTrue(ipc_stream.endswith(ARROW_IPC_EOS_MARKER))

        # Also place an "HGBF" FlatBuffer frame right after the Arrow IPC stream inside the SAME mmap file
        fb_frame = build_ast_vector_envelope(
            AstVectorEnvelope("mmap_sym", "mmap.rs", dim, num_rows, embeddings)
        )
        fb_offset = ((len(ipc_stream) + 63) // 64) * 64
        total_shm_size = fb_offset + len(fb_frame) + 64
        shm_path = os.path.join(self.tmpdir.name, "arrow_fb_shared.shm")

        with PosixMmapArrowIpcRegion(shm_path, size=total_shm_size, create=True) as region:
            region.write_bytes_at(0, ipc_stream)
            region.write_bytes_at(fb_offset, fb_frame)

            # Spawn independent Python child process attaching via MAP_SHARED to the same file
            py_dir = os.path.abspath(os.path.dirname(__file__))
            child_code = f"""
import sys
sys.path.insert(0, {py_dir!r})
from arrow_flatbuffers_ipc import (
    MojoArrowIpcBridge,
    PosixMmapArrowIpcRegion,
    make_arrow_f32_array_from_values,
    parse_arrow_ipc_stream_metadata,
    release_arrow_array,
)
with PosixMmapArrowIpcRegion({shm_path!r}, create=False) as child_reg:
    fields, batches = parse_arrow_ipc_stream_metadata(child_reg.mm[:{len(ipc_stream)}])
    assert len(batches) == 1
    b = batches[0]
    assert b.num_rows == {num_rows}
    assert b.body_offset % 64 == 0
    # Export zero-copy ArrowArray directly backed by POSIX mmap address
    keys_arr = child_reg.export_arrow_f32_column_from_batch(b, 0)
    q_vec = {embeddings[:dim]!r}
    q_arr = make_arrow_f32_array_from_values(q_vec)
    mojo = MojoArrowIpcBridge()
    scores = mojo.arrow_cosine_batch(q_arr, keys_arr, {num_rows}, {dim})
    cnt, fb_sum = mojo.flatbuf_verify_and_sum_f32_mmap(child_reg.mm, {fb_offset}, {len(fb_frame)})
    release_arrow_array(q_arr)
    release_arrow_array(keys_arr)
    print(f"CHILD_OK:{{scores[0]:.6f}},{{scores[1]:.6f}},{{cnt}},{{fb_sum:.6f}}")
"""
            env = os.environ.copy()
            env["HGB_MOJO_ARROW_LIB"] = self.mojo.lib_path
            res = subprocess.run(
                [sys.executable, "-c", child_code],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, f"Child failed:\n{res.stdout}\n{res.stderr}")
            line = res.stdout.strip().splitlines()[-1]
            self.assertTrue(line.startswith("CHILD_OK:"), line)
            parts = line.split(":", 1)[1].split(",")
            self.assertAlmostEqual(float(parts[0]), 1.0, places=5)
            self.assertAlmostEqual(
                float(parts[1]), _py_cosine(embeddings[:dim], embeddings[dim : 2 * dim]), places=5
            )
            self.assertEqual(int(parts[2]), len(embeddings))
            self.assertAlmostEqual(float(parts[3]), sum(embeddings), places=4)

            # Verify UTF-8 offsets + data in parent mmap zero-copy
            _schema, batches = parse_arrow_ipc_stream_metadata(region.mm[: len(ipc_stream)])
            b = batches[0]
            # Field 3 (utf8) starts at buffer index 3 + 3 + 2 = 8 (validity, offsets, data)
            off_buf = b.buffers[9]
            dat_buf = b.buffers[10]
            mv_offs = region.memoryview_slice(b.body_offset + off_buf.offset, off_buf.length, "i")
            mv_data = region.memoryview_slice(b.body_offset + dat_buf.offset, dat_buf.length)
            decoded_syms = [
                bytes(mv_data[mv_offs[i] : mv_offs[i + 1]]).decode("utf-8")
                for i in range(b.num_rows)
            ]
            mv_offs.release()
            mv_data.release()
            self.assertEqual(decoded_syms, symbols)

    def test_06_benchmark_posix_mmap_arrow_mojo_vs_json_socket_baseline(self):
        dim = 128
        num_rows = 64
        iterations = 150
        query = [math.sin(i * 0.11 + 0.5) for i in range(dim)]
        keys = [math.cos((r * dim + i) * 0.07) for r in range(num_rows) for i in range(dim)]

        # 1. JSON over Unix socket copy baseline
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
            json_acc = 0.0
            for _ in range(iterations):
                wire = json.dumps({"q": query, "keys": keys}).encode("utf-8")
                sock_a.sendall(struct.pack("<I", len(wire)) + wire)
                n_msg = struct.unpack("<I", recv_exact(sock_b, 4))[0]
                msg = json.loads(recv_exact(sock_b, n_msg).decode("utf-8"))
                q_m = msg["q"]
                k_m = msg["keys"]
                row0 = k_m[:dim]
                json_acc += _py_cosine(q_m, row0)
            json_elapsed = time.perf_counter() - t0
        finally:
            sock_a.close()
            sock_b.close()

        # 2. Zero-copy POSIX mmap Arrow IPC + Mojo SIMD batch cosine
        fields = [ArrowIpcFieldSpec("keys", "fixed_list_f32", list_size=dim)]
        ipc_stream = build_arrow_ipc_stream(fields, [keys], num_rows)
        shm_path = os.path.join(self.tmpdir.name, "bench_arrow.shm")

        with PosixMmapArrowIpcRegion(shm_path, size=len(ipc_stream) + 64, create=True) as region:
            region.write_bytes_at(0, ipc_stream)
            _fields, batches = parse_arrow_ipc_stream_metadata(region.mm[: len(ipc_stream)])
            keys_arr = region.export_arrow_f32_column_from_batch(batches[0], 0)
            q_arr = make_arrow_f32_array_from_values(query)
            out_buf = (ctypes.c_float * num_rows)()

            t1 = time.perf_counter()
            mojo_acc = 0.0
            for _ in range(iterations):
                rc = self.mojo.lib.hgb_mojo_arrow_cosine_batch(
                    ctypes.byref(q_arr),
                    ctypes.byref(keys_arr),
                    out_buf,
                    ctypes.c_int32(num_rows),
                    ctypes.c_int32(dim),
                )
                self.assertEqual(rc, num_rows)
                mojo_acc += float(out_buf[0])
            mojo_elapsed = time.perf_counter() - t1

            release_arrow_array(q_arr)
            release_arrow_array(keys_arr)

        self.assertAlmostEqual(json_acc, mojo_acc, places=3)
        json_us = (json_elapsed / iterations) * 1e6
        mojo_us = (mojo_elapsed / iterations) * 1e6
        speedup = json_us / max(mojo_us, 1e-9)
        print(
            f"\n[ARROW-MOJO-BENCH] JSON+Socket Copy (64x128 f32): {json_us:.1f} us/op | "
            f"Zero-Copy mmap Arrow + Mojo SIMD: {mojo_us:.1f} us/op (speedup: {speedup:.1f}x)"
        )
        self.assertLess(mojo_elapsed, json_elapsed)

    def test_07_mojo_arrow_spsc_lockless_ring_ipc(self):
        dim = 8
        slots = 4
        shm_path = os.path.join(self.tmpdir.name, "arrow_spsc_ring.shm")
        query = [math.sin(i * 0.35 + 0.2) for i in range(dim)]
        vectors = [
            [math.cos((s * dim + i) * 0.19) for i in range(dim)]
            for s in range(5)
        ]

        q_arr = make_arrow_f32_array_from_values(query)
        vec_arrays = [make_arrow_f32_array_from_values(v) for v in vectors]
        try:
            with PosixMmapArrowIpcRegion(shm_path, size=4096, create=True) as region:
                need_bytes = self.mojo.arrow_ring_init(
                    region, capacity_slots=slots, element_dim=dim
                )
                self.assertGreater(need_bytes, 0)

                for idx in range(slots):
                    self.mojo.arrow_ring_push_f32(region, vec_arrays[idx], seq=101 + idx)

                with self.assertRaises(BufferError):
                    self.mojo.arrow_ring_push_f32(region, vec_arrays[4], seq=105)

                seqs1, scores1 = self.mojo.arrow_ring_pop_cosine(region, q_arr, max_items=2)
                self.assertEqual(seqs1, [101, 102])
                for s_idx, got in enumerate(scores1):
                    self.assertAlmostEqual(got, _py_cosine(query, vectors[s_idx]), places=5)

                # Wrap-around push into freed slot
                self.mojo.arrow_ring_push_f32(region, vec_arrays[4], seq=105)
                seqs2, scores2 = self.mojo.arrow_ring_pop_cosine(region, q_arr, max_items=4)
                self.assertEqual(seqs2, [103, 104, 105])
                for offset_idx, got in enumerate(scores2):
                    self.assertAlmostEqual(
                        got, _py_cosine(query, vectors[2 + offset_idx]), places=5
                    )
        finally:
            release_arrow_array(q_arr)
            for va in vec_arrays:
                release_arrow_array(va)

    def test_08_mojo_multimodal_video_audio_zero_copy_npu_routing(self):
        out_dim = 16
        slots = 4
        shm_path = os.path.join(self.tmpdir.name, "arrow_multimodal_ring.shm")

        # 8x8 RGB video frame (192 bytes) + 128-sample Float32 mono audio buffer
        width, height, channels = 8, 8, 3
        rgb_bytes = bytearray()
        for y in range(height):
            for x in range(width):
                rgb_bytes.extend([(x * 32) % 256, (y * 32) % 256, 40])
        pcm_samples = [0.25 * math.sin(i * 0.2) for i in range(128)]

        # 2 NPU routing prototypes: [uniform positive-luma video bias] and [oscillating audio envelope]
        proto_0 = [1.0 / math.sqrt(out_dim) for _ in range(out_dim)]
        proto_1 = [((-1.0 if i % 2 else 1.0) * 0.1) for i in range(out_dim)]

        video_arr = make_arrow_u8_array_from_bytes(rgb_bytes)
        audio_arr = make_arrow_f32_array_from_values(pcm_samples)
        proto_arr = make_arrow_fixed_size_list_f32(proto_0 + proto_1, num_rows=2, dim=out_dim)
        try:
            with PosixMmapArrowIpcRegion(shm_path, size=4096, create=True) as region:
                need_bytes = self.mojo.multimodal_ring_init(
                    region, capacity_slots=slots, output_dim=out_dim
                )
                self.assertGreater(need_bytes, 0)

                self.mojo.multimodal_push_video_u8(
                    region, video_arr, width=width, height=height, channels=channels, seq=501
                )
                self.mojo.multimodal_push_audio_f32(
                    region, audio_arr, num_samples=len(pcm_samples), channels=1, seq=502
                )

                routed = self.mojo.multimodal_pop_npu_batch(
                    region, proto_arr, proto_count=2, max_items=8
                )
                self.assertEqual(len(routed), 2)
                seq_v, mod_v, score_v, proto_v = routed[0]
                seq_a, mod_a, score_a, _proto_a = routed[1]

                self.assertEqual(seq_v, 501)
                self.assertEqual(mod_v, 1)  # MODALITY_VIDEO_RGB_U8
                self.assertEqual(proto_v, 0)  # Positive video intensity aligns with proto_0
                self.assertGreater(score_v, 0.5)

                self.assertEqual(seq_a, 502)
                self.assertEqual(mod_a, 3)  # MODALITY_AUDIO_PCM_F32
                self.assertGreaterEqual(score_a, -1.0)
                self.assertLessEqual(score_a, 1.0)
        finally:
            release_arrow_array(video_arr)
            release_arrow_array(audio_arr)
            release_arrow_array(proto_arr)


if __name__ == "__main__":
    unittest.main()
