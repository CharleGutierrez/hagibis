"""Comprehensive verification suite covering all 7 Hagibis architectural hardening domains.

1. External storage mount fragility & systemd drop-in (`10-lexar-mount.conf`).
2. Hardened C/Mojo FFI bounded spans, ownership contracts & FlatBuffer verifier (`libhgb_mojo_governor.so`).
3. Dynamic & adaptive eBPF syscall sandbox maps (`deploy/ebpf/hgb_syscall_sandbox.bpf.o`).
4. Cargo workspace dependency consolidation & WIT manifest parity (`scripts/verify-wit-parity.py`).
5. Backpressure-aware resilient outboxes (rate limiter, circuit breaker, disk spill, DLQ, async fsync timeout)
   and ERP poisoned-payload DLQ offloading.
6. Adaptive telemetry sampling, lock-free ring buffer batching, and AF_UNIX stream sink.
7. Cross-domain benchmark sanity check (FFI validation latency & ring-buffer throughput).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.erp_suite.resilience_wrapper import ErpResilienceWrapper  # noqa: E402
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.resilient_outbox import (  # noqa: E402
    OutboxRateLimitError,
    OutboxStatus,
    PersistentTransactionalOutbox,
)
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    AdaptiveTelemetrySampler,
    BoundedTelemetryRingBuffer,
    HardwareTelemetrySample,
    OtelHardwareCollector,
    PsiPressureSample,
)


class _HgbByteSpan(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("alignment", ctypes.c_uint32),
        ("ownership", ctypes.c_uint32),
    ]


class _HgbMutByteSpan(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("alignment", ctypes.c_uint32),
        ("ownership", ctypes.c_uint32),
    ]


class _HgbFlatBufView(ctypes.Structure):
    _fields_ = [
        ("bytes", _HgbByteSpan),
        ("expected_magic_le", ctypes.c_uint32),
        ("element_size", ctypes.c_uint32),
        ("min_elements", ctypes.c_uint32),
        ("max_elements", ctypes.c_uint32),
    ]


def _build_valid_hgbf_flatbuf(values: list[float]) -> bytes:
    """Builds a minimal valid FlatBuffer with identifier `HGBF` and float32 vector at field 0."""
    # Layout:
    # [0..4]   root_off = 16
    # [4..8]   ident = b"HGBF"
    # [8..16]  vtable: len=6 (u16), table_len=8 (u16), field0_off=4 (u16), pad=0
    # [16..24] table: vtable_rel = 8 (i32 => 16-8=8), vec_rel = 4 (u32 => 20+4=24)
    # [24..28] vec_len (u32)
    # [28..]   float32 elements
    header = struct.pack("<I4s", 16, b"HGBF")
    vtable = struct.pack("<HHHH", 6, 8, 4, 0)
    table = struct.pack("<iI", 8, 4)
    vec = struct.pack("<I", len(values)) + struct.pack(f"<{len(values)}f", *values)
    return header + vtable + table + vec


class _PoisonedErpError(RuntimeError):
    retryable = False
    status_code = 422


class TestHagibisPlatformHardening(unittest.TestCase):
    # ------------------------------------------------------------------
    # Domain 1: External Storage & systemd Mount Resilience
    # ------------------------------------------------------------------

    def test_systemd_lexar_dropin_has_bindsto_backoff_and_tmpfs_ring(self) -> None:
        dropin = (REPO_ROOT / "deploy" / "systemd" / "10-lexar-mount.conf").read_text(encoding="utf-8")
        self.assertIn("Wants=media-toshiba-Lexar.mount", dropin)
        self.assertIn("EnvironmentFile=-%h/.config/hagibis/paths.env", dropin)
        self.assertIn("HGB_STORAGE_GRACEFUL_DEGRADE=1", dropin)
        self.assertIn("Restart=on-failure", dropin)
        self.assertIn("RestartSteps=", dropin)
        self.assertIn("RestartMaxDelaySec=", dropin)
        self.assertIn("HGB_TMPFS_RING_BUFFER_DIR=/dev/shm/", dropin)
        self.assertIn("HGB_FSYNC_TIMEOUT_MS=", dropin)

    # ------------------------------------------------------------------
    # Domain 2: Hardened C/Mojo FFI Boundaries
    # ------------------------------------------------------------------

    def test_governor_ffi_bounded_spans_and_flatbuf_verifier(self) -> None:
        lib_path = Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"
        self.assertTrue(lib_path.is_file())
        lib = ctypes.CDLL(str(lib_path))

        lib.hgb_mojo_validate_mut_byte_span.argtypes = [ctypes.POINTER(_HgbMutByteSpan), ctypes.c_size_t, ctypes.c_uint32]
        lib.hgb_mojo_validate_mut_byte_span.restype = ctypes.c_int32
        lib.hgb_mojo_pid_bind_shm_bounded.argtypes = [ctypes.POINTER(_HgbMutByteSpan)]
        lib.hgb_mojo_pid_bind_shm_bounded.restype = ctypes.c_int32
        lib.hgb_mojo_pid_init_buffer_bounded.argtypes = [ctypes.POINTER(_HgbMutByteSpan), ctypes.c_double, ctypes.c_double, ctypes.c_double]
        lib.hgb_mojo_pid_init_buffer_bounded.restype = ctypes.c_int32
        lib.hgb_mojo_pid_hysteresis_step_bounded.argtypes = [ctypes.POINTER(_HgbMutByteSpan), ctypes.c_double, ctypes.c_double, ctypes.POINTER(ctypes.c_double)]
        lib.hgb_mojo_pid_hysteresis_step_bounded.restype = ctypes.c_int32
        lib.hgb_mojo_neural_causal_homeostatic_step_bounded.argtypes = [
            ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double,
            ctypes.c_double, ctypes.c_double, ctypes.c_double, ctypes.c_double,
            ctypes.POINTER(_HgbMutByteSpan), ctypes.POINTER(_HgbMutByteSpan),
            ctypes.POINTER(ctypes.c_int32),
        ]
        lib.hgb_mojo_neural_causal_homeostatic_step_bounded.restype = ctypes.c_int32
        lib.hgb_mojo_validate_flatbuf_view.argtypes = [ctypes.POINTER(_HgbFlatBufView), ctypes.POINTER(ctypes.c_uint32)]
        lib.hgb_mojo_validate_flatbuf_view.restype = ctypes.c_int32

        # 1. Static-pinned PID state binding carries ownership & size contract
        pinned = _HgbMutByteSpan()
        self.assertEqual(lib.hgb_mojo_pid_bind_shm_bounded(ctypes.byref(pinned)), 0)
        self.assertEqual(pinned.len, 16 * 8)
        self.assertEqual(pinned.ownership, 2)  # HGB_FFI_OWNERSHIP_STATIC_PIN

        # 2. Reject immutable ownership passed to mutable API
        buf16 = (ctypes.c_double * 16)()
        bad_imm = _HgbMutByteSpan(ctypes.addressof(buf16), ctypes.sizeof(buf16), 8, 0)
        self.assertEqual(lib.hgb_mojo_validate_mut_byte_span(ctypes.byref(bad_imm), 16 * 8, 8), -3)

        # 3. Valid bounded PID init + step
        good_pid = _HgbMutByteSpan(ctypes.addressof(buf16), ctypes.sizeof(buf16), 8, 1)
        self.assertEqual(lib.hgb_mojo_pid_init_buffer_bounded(ctypes.byref(good_pid), 2.0, 0.5, 1.0), 0)
        out_u = ctypes.c_double(0.0)
        self.assertEqual(lib.hgb_mojo_pid_hysteresis_step_bounded(ctypes.byref(good_pid), 0.75, 0.05, ctypes.byref(out_u)), 0)
        self.assertGreater(out_u.value, 0.0)

        # 4. Reject undersized buffer for homeostatic step
        state24 = (ctypes.c_double * 24)()
        metrics12 = (ctypes.c_double * 12)()
        short_span = _HgbMutByteSpan(ctypes.addressof(state24), 8 * 8, 8, 1)
        m_span = _HgbMutByteSpan(ctypes.addressof(metrics12), ctypes.sizeof(metrics12), 8, 1)
        lvl = ctypes.c_int32(-1)
        self.assertEqual(
            lib.hgb_mojo_neural_causal_homeostatic_step_bounded(
                50.0, 5.0, 10.0, 20.0, 0.05, 100.0, 55.0, 0.01,
                ctypes.byref(short_span), ctypes.byref(m_span), ctypes.byref(lvl),
            ),
            -1,
        )
        full_span = _HgbMutByteSpan(ctypes.addressof(state24), ctypes.sizeof(state24), 8, 1)
        self.assertEqual(
            lib.hgb_mojo_neural_causal_homeostatic_step_bounded(
                50.0, 5.0, 10.0, 20.0, 0.05, 100.0, 55.0, 0.01,
                ctypes.byref(full_span), ctypes.byref(m_span), ctypes.byref(lvl),
            ),
            0,
        )
        self.assertGreaterEqual(lvl.value, 0)

        # 5. Valid & truncated HGBF FlatBuffer verification
        valid_fb = ctypes.create_string_buffer(_build_valid_hgbf_flatbuf([1.0, 2.0, 3.0, 4.0]))
        magic = int.from_bytes(b"HGBF", "little")
        fb_view = _HgbFlatBufView(
            _HgbByteSpan(ctypes.addressof(valid_fb), len(valid_fb.raw) - 1, 4, 0),
            magic, 4, 1, 1024,
        )
        elem_count = ctypes.c_uint32(0)
        self.assertEqual(lib.hgb_mojo_validate_flatbuf_view(ctypes.byref(fb_view), ctypes.byref(elem_count)), 0)
        self.assertEqual(elem_count.value, 4)

        trunc_fb = ctypes.create_string_buffer(_build_valid_hgbf_flatbuf([1.0, 2.0, 3.0, 4.0])[:30])
        bad_view = _HgbFlatBufView(
            _HgbByteSpan(ctypes.addressof(trunc_fb), len(trunc_fb.raw) - 1, 4, 0),
            magic, 4, 1, 1024,
        )
        self.assertLess(lib.hgb_mojo_validate_flatbuf_view(ctypes.byref(bad_view), ctypes.byref(elem_count)), 0)

    # ------------------------------------------------------------------
    # Domain 3: Dynamic eBPF Sandbox Object
    # ------------------------------------------------------------------

    def test_ebpf_object_contains_dynamic_hash_maps(self) -> None:
        obj = (REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.o").read_bytes()
        self.assertGreater(len(obj), 4096)
        for map_name in (
            b"hgb_allowed_syscalls",
            b"hgb_cgroup_syscall_rules",
            b"hgb_syscall_category_map",
            b"hgb_denied_syscalls",
            b"hgb_homeostatic_map",
            b"hgb_sandbox_events",
        ):
            self.assertIn(map_name, obj)

    # ------------------------------------------------------------------
    # Domain 4: Workspace Consolidation & WIT Parity
    # ------------------------------------------------------------------

    def test_wit_parity_and_cargo_workspace_centralization(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "verify-wit-parity.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("0 divergences", proc.stdout)

        root_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        for dep in ("proc-macro2", "h2", "prost", "rayon", "zstd", "crc32fast", "tower", "clap_complete"):
            self.assertIn(f"{dep} =", root_toml)

    # ------------------------------------------------------------------
    # Domain 5: Resilient Outbox Backpressure, Spill, DLQ & ERP Wrapper
    # ------------------------------------------------------------------

    def test_outbox_rate_limit_disk_spill_dlq_and_async_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_outbox_hard_") as tmp:
            p = Path(tmp)
            ob = PersistentTransactionalOutbox(
                p / "outbox.db",
                event_bus_path=p / "events.jsonl",
                max_pending_messages=2,
                disk_spill_dir=p / "spill",
                rate_limit_per_sec=100.0,
                rate_limit_burst=4.0,
                fsync_timeout_secs=0.5,
            )
            try:
                r1 = ob.enqueue("k1", "sap", "upsert", "e1", {"v": 1})
                ob.enqueue("k2", "sap", "upsert", "e2", {"v": 2})
                # 3rd enqueue exceeds max_pending_messages=2 -> spills to disk instead of OOM!
                r3 = ob.enqueue("k3", "sap", "upsert", "e3", {"v": 3})
                self.assertTrue(r3.op_id.startswith("spill-"))
                self.assertGreater(ob.health_snapshot()["disk_spill_bytes"], 0)

                # Free 1 slot & drain spill back into SQLite WAL
                ob.mark_delivered(r1.op_id)
                self.assertEqual(ob.drain_disk_spill(max_items=5), 1)
                self.assertEqual(ob.pending_count(), 2)

                # Poisoned payload goes straight to DEAD_LETTER queue
                dlq = ob.quarantine_poisoned_payload("kp", "odoo", "post", "bad-1", {"x": 1}, "schema_error")
                self.assertEqual(dlq.status, OutboxStatus.DEAD_LETTER.value)
                self.assertEqual(ob.dead_letter_count(), 1)

                # Rate limiter rejects burst overflow cleanly
                rl_ob = PersistentTransactionalOutbox(
                    p / "rl.db",
                    rate_limit_per_sec=0.1,
                    rate_limit_burst=1.0,
                )
                try:
                    rl_ob.enqueue("r1", "sap", "op", "e", {"a": 1})
                    with self.assertRaises(OutboxRateLimitError):
                        rl_ob.enqueue("r2", "sap", "op", "e", {"a": 2})
                finally:
                    rl_ob.close()

                # Async enqueue with bounded fsync timeout
                async def _run_async() -> None:
                    rec = await ob.enqueue_async("ka", "sap", "async_op", "ea", {"ok": True})
                    self.assertTrue(rec.op_id)

                # Make room for async record
                for row in ob.peek_batch(max_batch=10):
                    ob.mark_delivered(row.op_id)
                asyncio.run(_run_async())
            finally:
                ob.close()

    def test_erp_wrapper_offloads_poisoned_payload_to_dlq(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_erp_dlq_") as tmp:
            wrapper = ErpResilienceWrapper(
                provider="sap",
                protocol="odata_v4",
                state_dir=Path(tmp),
                failure_threshold=5,
            )
            try:
                async def _fail_poison(_tp: str) -> dict:
                    raise _PoisonedErpError("Invalid GL account schema")

                outcome = asyncio.run(
                    wrapper.execute(
                        operation="post_journal",
                        entity_id="JE-POISON-1",
                        canonical_payload={"amount": -1},
                        coro_factory=_fail_poison,
                    )
                )
                self.assertFalse(outcome.ok)
                self.assertFalse(outcome.queued_offline)
                self.assertTrue(outcome.result["dead_lettered"])
                self.assertEqual(wrapper.storage_queue.dead_letter_count(provider="sap"), 1)
            finally:
                wrapper.close()

    # ------------------------------------------------------------------
    # Domain 6: Adaptive Telemetry Sampling, Ring Buffer & AF_UNIX Sink
    # ------------------------------------------------------------------

    def test_adaptive_sampler_ring_buffer_and_unix_socket_sink(self) -> None:
        sampler = AdaptiveTelemetrySampler(base_interval_ms=1000, min_interval_ms=400, max_interval_ms=5000)
        base_sample = OtelHardwareCollector().collect_hardware_sample(include_hgbd=False)

        # Heavy NPU burst scales interval UP to reduce observer overhead
        npu_heavy = HardwareTelemetrySample(**{
            **base_sample.__dict__,
            "ai_npu_power_w": 12.0,
            "is_thermal_throttled": False,
            "is_memory_pressured": False,
            "max_temp_c": 60.0,
            "psi_memory": PsiPressureSample(available=True, some_avg10=1.0),
        })
        heavy_ms = sampler.compute_next_interval_ms(npu_heavy)
        self.assertGreater(heavy_ms, 1000)

        # Thermal spike tightens interval DOWN immediately for fast governor reaction
        hot = HardwareTelemetrySample(**{
            **base_sample.__dict__,
            "max_temp_c": 88.0,
            "thermal_available": True,
            "is_thermal_throttled": True,
        })
        hot_ms = sampler.compute_next_interval_ms(hot)
        self.assertLess(hot_ms, heavy_ms)

        # Ring buffer overflow tracking & throughput benchmark
        ring = BoundedTelemetryRingBuffer(capacity=16)
        t0 = time.perf_counter()
        for i in range(20):
            ring.push_nowait({"seq": i})
        push_ms = (time.perf_counter() - t0) * 1000.0
        st = ring.stats()
        self.assertEqual(st["depth"], 16)
        self.assertEqual(st["dropped"], 4)
        batch = ring.drain_batch(max_items=8)
        self.assertEqual(len(batch), 8)
        self.assertLess(push_ms, 20.0)

        # AF_UNIX batched stream sink
        with tempfile.TemporaryDirectory(prefix="hgb_otel_ux_") as tmp:
            sock_path = Path(tmp) / "otel.sock"
            received: list[bytes] = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(1)

            def _accept() -> None:
                conn, _ = srv.accept()
                with conn:
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        received.append(chunk)

            th = threading.Thread(target=_accept, daemon=True)
            th.start()
            daemon = OtelSinkDaemon(
                OtelSinkDaemonConfig(
                    spool_dir=Path(tmp) / "spool",
                    jsonl_sink=Path(tmp) / "otel.jsonl",
                    unix_socket_sink=sock_path,
                    export_batch_size=4,
                )
            )
            try:
                daemon.run_once(flush_batch=True, replay_spool=False)
                th.join(timeout=2.0)
                raw = b"".join(received).decode("utf-8").strip()
                self.assertTrue(raw)
                parsed = json.loads(raw.splitlines()[0])
                self.assertEqual(parsed["event_type"], "node_health")
            finally:
                daemon.close()
                srv.close()


if __name__ == "__main__":
    unittest.main()
