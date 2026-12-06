#!/usr/bin/env python3
"""
test_posix_shm_spsc_cabi.py

Unit tests, live cross-process / cross-language Rust binary layout parity checks,
and throughput benchmarks for POSIX Shared-Memory SPSC Ring Buffers & Zero-Copy
Canonical ABI tensors (`PosixShmSpscRing`, `PosixShmTensorBridge`).
"""

import array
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
from component_model_cabi import (
    CABI_ABI_VERSION,
    CABI_ARENA_DATA_START,
    CABI_ARENA_MAGIC,
    CABI_SHM_ACTIVE_FLAGS_OFFSET,
    CABI_SHM_DTYPE_F32,
    CABI_SHM_DTYPE_I8,
    CABI_SHM_FLAG_ACTIVE,
    CABI_SHM_FLAG_PAIRED_ARENA,
    CABI_SHM_HEAD_OFFSET,
    CABI_SHM_OP_RAW_TENSOR,
    CABI_SHM_SPSC_HEADER_SIZE,
    CABI_SHM_SPSC_MAGIC,
    CABI_SHM_SPSC_SLOT_SIZE,
    CABI_SHM_SPSC_VERSION,
    CABI_SHM_TAIL_OFFSET,
    CABI_SLOT_FLAG_HAS_ADLER32,
    CabiSlice,
    CabiTensorDescriptorSlot,
    PosixShmRingFullError,
    PosixShmSpscRing,
    PosixShmTensorBridge,
    SHM_RING_HEADER_STRUCT,
    SHM_TENSOR_SLOT_STRUCT,
    calculate_adler32_zerocopy,
    default_posix_shm_dir,
)


class TestPosixShmSpscCabi(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="hgb_shm_spsc_py_")
        self.ring_path = os.path.join(self.tmpdir.name, "test_ring.shm")
        self.arena_path = os.path.join(self.tmpdir.name, "test_arena.shm")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_01_header_slot_layout_and_cache_alignment(self):
        self.assertEqual(SHM_RING_HEADER_STRUCT.size, 256)
        self.assertEqual(SHM_TENSOR_SLOT_STRUCT.size, 64)
        self.assertEqual(CABI_SHM_SPSC_MAGIC, 0x5350534343414249)
        self.assertEqual(CABI_SHM_SPSC_MAGIC.to_bytes(8, "big"), b"SPSCCABI")

        shm_dir = default_posix_shm_dir()
        dev_ring = os.path.join(shm_dir, f"hgb_py_test01_ring_{os.getpid()}.shm")
        dev_arena = os.path.join(shm_dir, f"hgb_py_test01_arena_{os.getpid()}.shm")

        with PosixShmTensorBridge(
            dev_ring,
            dev_arena,
            capacity_slots=32,
            arena_capacity_bytes=128 * 1024,
            unlink_on_close=True,
        ) as bridge:
            base = bridge.ring.buffer_address()
            head_addr = bridge.ring.head_address()
            tail_addr = bridge.ring.tail_address()
            self.assertEqual(head_addr - base, CABI_SHM_HEAD_OFFSET)
            self.assertEqual(tail_addr - base, CABI_SHM_TAIL_OFFSET)
            self.assertEqual(head_addr % 64, 0)
            self.assertEqual(tail_addr % 64, 0)

            hdr = bridge.ring.read_header()
            self.assertEqual(hdr.magic, CABI_SHM_SPSC_MAGIC)
            self.assertEqual(hdr.version, CABI_SHM_SPSC_VERSION)
            self.assertEqual(hdr.capacity_slots, 32)
            self.assertEqual(hdr.slot_size, CABI_SHM_SPSC_SLOT_SIZE)
            self.assertEqual(hdr.mask, 31)
            self.assertEqual(hdr.slots_offset, CABI_SHM_SPSC_HEADER_SIZE)
            self.assertEqual(hdr.arena_magic, CABI_ARENA_MAGIC)
            self.assertEqual(hdr.arena_version, CABI_ABI_VERSION)
            self.assertEqual(hdr.arena_shm_size, bridge.arena.capacity_bytes)
            self.assertEqual(hdr.ring_shm_size, 256 + 32 * 64)
            self.assertNotEqual(hdr.active_flags & CABI_SHM_FLAG_ACTIVE, 0)
            self.assertNotEqual(hdr.active_flags & CABI_SHM_FLAG_PAIRED_ARENA, 0)

            slot = CabiTensorDescriptorSlot(
                seq=5,
                arena_offset=4096,
                elem_count=12,
                elem_size=4,
                dtype_tag=CABI_SHM_DTYPE_F32,
                op_code=CABI_SHM_OP_RAW_TENSOR,
                flags=CABI_SLOT_FLAG_HAS_ADLER32,
                timestamp_ns=987654321,
                meta=0x1122334455667788,
                payload_adler32=0xAABBCCDD,
                dim0=3,
                dim1=4,
                reserved=0,
            )
            raw = slot.to_bytes()
            self.assertEqual(len(raw), 64)
            self.assertEqual(CabiTensorDescriptorSlot.unpack_from(raw, 0), slot)

        self.assertFalse(os.path.exists(dev_ring))
        self.assertFalse(os.path.exists(dev_arena))

    def test_02_spsc_ring_wraparound_backpressure_and_adler32(self):
        with PosixShmSpscRing(path=self.ring_path, capacity_slots=4, unlink_on_close=True) as ring:
            self.assertTrue(ring.is_empty())
            self.assertIsNone(ring.try_dequeue_slot())

            for round_idx in range(30):
                for k in range(4):
                    seq_expected = round_idx * 4 + k
                    slot = CabiTensorDescriptorSlot(
                        seq=0,
                        arena_offset=CABI_ARENA_DATA_START + k * 64,
                        elem_count=8,
                        elem_size=4,
                        dtype_tag=CABI_SHM_DTYPE_F32,
                        meta=seq_expected,
                    )
                    seq = ring.enqueue_slot(slot)
                    self.assertEqual(seq, seq_expected)

                self.assertTrue(ring.is_full())
                self.assertEqual(ring.available(), 4)
                self.assertEqual(ring.remaining_capacity(), 0)
                self.assertIsNone(ring.try_enqueue_slot(slot))
                with self.assertRaises(PosixShmRingFullError):
                    ring.enqueue_slot(slot)

                for k in range(4):
                    seq_expected = round_idx * 4 + k
                    popped = ring.try_dequeue_slot()
                    self.assertIsNotNone(popped)
                    self.assertEqual(popped.seq, seq_expected)
                    self.assertEqual(popped.meta, seq_expected)

                self.assertTrue(ring.is_empty())
                self.assertIsNone(ring.try_dequeue_slot())

            with self.assertRaises(ValueError):
                PosixShmSpscRing(anonymous=True, capacity_slots=6)

    def test_03_zerocopy_memoryview_f32_i8_and_tamper_detection(self):
        with PosixShmTensorBridge(
            self.ring_path,
            self.arena_path,
            capacity_slots=16,
            arena_capacity_bytes=128 * 1024,
        ) as writer, PosixShmTensorBridge(
            self.ring_path,
            self.arena_path,
            attach=True,
        ) as reader:
            # 1. Direct reserve + zero-copy memoryview write (no numpy, no intermediate copies)
            reserved = writer.reserve_f32_slice(6, align=64)
            with writer.borrow_f32_view(reserved) as fmv:
                self.assertEqual(fmv.format, "f")
                for i in range(6):
                    fmv[i] = float(i) * 1.5 - 2.0

            slot0 = writer.enqueue_borrowed_slice(
                reserved,
                dtype_tag=CABI_SHM_DTYPE_F32,
                elem_size=4,
                dim0=2,
                dim1=3,
                meta=101,
                compute_adler32=True,
            )
            self.assertEqual(slot0.seq, 0)
            self.assertNotEqual(slot0.flags & CABI_SLOT_FLAG_HAS_ADLER32, 0)

            # Mutate element in-place before commit and verify attached reader observes exact live memory
            with writer.borrow_f32_view(reserved) as wmv, reader.borrow_f32_view(reserved) as rmv:
                wmv[5] = 77.25
                self.assertAlmostEqual(rmv[5], 77.25, places=6)
                # Restore original value so Adler-32 matches
                wmv[5] = 5.0 * 1.5 - 2.0

            with reader.consume_tensor_view(verify_adler32=True) as item:
                self.assertIsNotNone(item)
                rslot, rmv = item
                self.assertEqual(rslot.seq, 0)
                self.assertEqual(rslot.dim0, 2)
                self.assertEqual(rslot.dim1, 3)
                self.assertEqual(rmv.format, "f")
                self.assertAlmostEqual(rmv[0], -2.0, places=6)
                self.assertAlmostEqual(rmv[5], 5.5, places=6)

            # 2. Signed int8 zero-copy tensor transfer
            i8_vals = [-128, -42, -1, 0, 17, 64, 127]
            slot1 = writer.enqueue_i8_tensor(i8_vals, dim0=1, dim1=7, meta=202, compute_adler32=True)
            self.assertEqual(slot1.seq, 1)
            with reader.consume_tensor_view(verify_adler32=True) as item_i8:
                self.assertIsNotNone(item_i8)
                rslot1, bmv = item_i8
                self.assertEqual(rslot1.dtype_tag, CABI_SHM_DTYPE_I8)
                self.assertEqual(bmv.format, "b")
                self.assertEqual(list(bmv), i8_vals)

            # 3. Deliberate 1-byte mmap corruption caught by Adler-32
            bad_slot = writer.enqueue_i8_tensor([10, 20, 30, 40], dim0=1, dim1=4, compute_adler32=True)
            with writer.borrow_u8_view(bad_slot) as umv:
                umv[1] ^= 0xFF
            with self.assertRaises(ValueError):
                with reader.consume_tensor_view(verify_adler32=True):
                    pass
            # Drain corrupted slot cleanly
            reader.ring.try_dequeue_slot()

            # 4. Out-of-bounds and alignment guards
            with self.assertRaises(MemoryError):
                reader.validate_slot_arena_range(
                    CabiTensorDescriptorSlot(0, 128, 4, 4, CABI_SHM_DTYPE_F32)
                )
            with self.assertRaises(ValueError):
                reader.validate_slot_arena_range(
                    CabiTensorDescriptorSlot(0, CABI_ARENA_DATA_START + 1, 4, 4, CABI_SHM_DTYPE_F32)
                )

    def test_04_live_cross_process_python_multiprocess_ipc(self):
        total_frames = 200
        with PosixShmTensorBridge(
            self.ring_path,
            self.arena_path,
            capacity_slots=16,
            arena_capacity_bytes=512 * 1024,
        ) as parent_bridge:
            py_dir = os.path.abspath(os.path.dirname(__file__))
            child_code = f"""
import sys, time
sys.path.insert(0, {py_dir!r})
from component_model_cabi import PosixShmTensorBridge, PosixShmRingFullError

with PosixShmTensorBridge({self.ring_path!r}, {self.arena_path!r}, attach=True) as prod:
    for seq in range({total_frames}):
        while True:
            try:
                if seq % 2 == 0:
                    prod.enqueue_f32_tensor(
                        [float(seq), float(seq) + 0.25, -1.5, 4.0],
                        dim0=1,
                        dim1=4,
                        meta=seq,
                        compute_adler32=True,
                    )
                else:
                    v = (seq % 120) - 60
                    prod.enqueue_i8_tensor(
                        [v, v + 1, -v, 127],
                        dim0=1,
                        dim1=4,
                        meta=seq,
                        compute_adler32=True,
                    )
                break
            except PosixShmRingFullError:
                time.sleep(0.0002)
"""
            proc = subprocess.Popen(
                [sys.executable, "-c", child_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            received = 0
            deadline = time.monotonic() + 15.0
            while received < total_frames:
                if time.monotonic() > deadline:
                    proc.kill()
                    self.fail(f"Timed out waiting for multiprocess SPSC frames (received={received})")
                with parent_bridge.consume_tensor_view(verify_adler32=True) as item:
                    if item is None:
                        time.sleep(0.0002)
                        continue
                    slot, mv = item
                    self.assertEqual(slot.seq, received)
                    self.assertEqual(slot.meta, received)
                    if received % 2 == 0:
                        self.assertEqual(mv.format, "f")
                        self.assertAlmostEqual(mv[0], float(received), places=5)
                        self.assertAlmostEqual(mv[1], float(received) + 0.25, places=5)
                    else:
                        v = (received % 120) - 60
                        self.assertEqual(mv.format, "b")
                        self.assertEqual(list(mv), [v, v + 1, -v, 127])
                    received += 1

            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 0, f"Child failed:\nstdout={stdout}\nstderr={stderr}")
            self.assertTrue(parent_bridge.ring.is_empty())

    def test_05_live_rust_binary_layout_parity_and_cross_language_shm(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        with PosixShmTensorBridge(
            self.ring_path,
            self.arena_path,
            capacity_slots=16,
            arena_capacity_bytes=256 * 1024,
        ) as py_bridge:
            py_f32 = [10.5, -20.25, 30.75, 40.0]
            py_i8 = [-128, -5, 0, 5, 127]
            s0 = py_bridge.enqueue_f32_tensor(py_f32, dim0=2, dim1=2, meta=0x1111, compute_adler32=True)
            s1 = py_bridge.enqueue_i8_tensor(py_i8, dim0=1, dim1=5, meta=0x2222, compute_adler32=True)

            # Verify Python's Adler-32 matches raw bytes directly
            with py_bridge.borrow_u8_view(
                CabiSlice(s0.arena_offset, s0.payload_byte_len())
            ) as raw0:
                self.assertEqual(calculate_adler32_zerocopy(raw0), s0.payload_adler32)

            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = "/var/tmp/hagibis-target"
            env["HGB_SHM_VERIFY_RING_PATH"] = self.ring_path
            env["HGB_SHM_VERIFY_ARENA_PATH"] = self.arena_path

            res = subprocess.run(
                [
                    "cargo",
                    "test",
                    "--offline",
                    "-p",
                    "hgb-wasm-kernel",
                    "--test",
                    "posix_shm_spsc_cabi_test",
                    "test_07_rust_python_env_shm_interop",
                    "--",
                    "--exact",
                    "--nocapture",
                ],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"Rust cross-language shm parity helper failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
            )
            combined = res.stdout + "\n" + res.stderr
            self.assertIn(
                f"RUST_LAYOUT:header={SHM_RING_HEADER_STRUCT.size},"
                f"slot={SHM_TENSOR_SLOT_STRUCT.size},"
                f"head={CABI_SHM_HEAD_OFFSET},"
                f"tail={CABI_SHM_TAIL_OFFSET},"
                f"active={CABI_SHM_ACTIVE_FLAGS_OFFSET}",
                combined,
            )
            self.assertIn("RUST_ENQUEUED:drained=2", combined)

            # Python reads Rust's enqueued slots directly from the same live mmap ring & arena!
            self.assertEqual(py_bridge.ring.load_head(), 2)
            self.assertEqual(py_bridge.ring.load_tail(), 4)

            with py_bridge.consume_tensor_view(verify_adler32=True) as item_r0:
                self.assertIsNotNone(item_r0)
                rslot0, rmv0 = item_r0
                self.assertEqual(rslot0.seq, 2)
                self.assertEqual(rslot0.meta, 0xABCD0001)
                self.assertEqual(rslot0.dim0, 2)
                self.assertEqual(rslot0.dim1, 2)
                self.assertEqual(rmv0.format, "f")
                for got, exp in zip(rmv0, [3.14159, -2.71828, 1.41421, 99.5]):
                    self.assertAlmostEqual(got, exp, places=4)

            with py_bridge.consume_tensor_view(verify_adler32=True) as item_r1:
                self.assertIsNotNone(item_r1)
                rslot1, rmv1 = item_r1
                self.assertEqual(rslot1.seq, 3)
                self.assertEqual(rslot1.meta, 0xABCD0002)
                self.assertEqual(rmv1.format, "b")
                self.assertEqual(list(rmv1), [-100, -1, 0, 64, 125])

            self.assertTrue(py_bridge.ring.is_empty())

    def test_06_throughput_vs_json_copy_baseline(self):
        dim = 128
        iterations = 400
        vec_list = [math.sin(i * 0.03) for i in range(dim)]
        vec_arr = array.array("f", vec_list)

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
            json_sum = 0.0
            for seq in range(iterations):
                wire = json.dumps({"seq": seq, "data": vec_list}).encode("utf-8")
                sock_a.sendall(struct.pack("<I", len(wire)) + wire)
                n_msg = struct.unpack("<I", recv_exact(sock_b, 4))[0]
                msg = json.loads(recv_exact(sock_b, n_msg).decode("utf-8"))
                json_sum += msg["data"][0] + msg["data"][-1]
            json_elapsed = time.perf_counter() - t0
        finally:
            sock_a.close()
            sock_b.close()

        with PosixShmTensorBridge(
            self.ring_path,
            self.arena_path,
            capacity_slots=64,
            arena_capacity_bytes=512 * 1024,
        ) as bridge:
            pre_slice = bridge.arena.lower_f32_slice(vec_arr, align=64)
            t1 = time.perf_counter()
            shm_sum = 0.0
            for seq in range(iterations):
                with bridge.borrow_f32_view(pre_slice) as wmv:
                    wmv[0] = vec_arr[0]
                bridge.enqueue_borrowed_slice(
                    pre_slice,
                    dtype_tag=CABI_SHM_DTYPE_F32,
                    elem_size=4,
                    dim0=1,
                    dim1=dim,
                    meta=seq,
                    compute_adler32=False,
                )
                with bridge.consume_tensor_view(verify_adler32=False) as item:
                    self.assertIsNotNone(item)
                    _slot, rmv = item
                    shm_sum += rmv[0] + rmv[-1]
            shm_elapsed = time.perf_counter() - t1

        self.assertAlmostEqual(json_sum, shm_sum, places=3)
        json_us = (json_elapsed / iterations) * 1e6
        shm_us = (shm_elapsed / iterations) * 1e6
        speedup = json_us / max(shm_us, 1e-9)
        print(
            f"\n[PY-SHM-BENCH] JSON+Copy IPC: {json_us:.2f} us/op | "
            f"POSIX SHM SPSC Zero-Copy: {shm_us:.2f} us/op (speedup: {speedup:.2f}x)"
        )
        self.assertLess(shm_elapsed, json_elapsed)


if __name__ == "__main__":
    unittest.main()
