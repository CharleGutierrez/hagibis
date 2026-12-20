"""End-to-end verification suite for the 5 Hagibis refactoring & security hardening directives."""

from __future__ import annotations

import asyncio
import ctypes
import tempfile
import unittest
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    CausalVectorClock,
    EnterpriseBusEvent,
    RaftQuorumCoordinator,
    UnifiedEnterpriseEventBus,
)
from integrations.erp_suite.resilience_wrapper import (  # noqa: E402
    DEFAULT_PROVIDER_TOKEN_BUCKETS,
    ErpResilienceWrapper,
)


class TestHagibisHardeningDirectivesV2(unittest.TestCase):
    # 1. eBPF Wasm memory-region whitelist map
    def test_ebpf_object_has_wasm_mem_region_whitelist(self) -> None:
        obj = (REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.o").read_bytes()
        self.assertIn(b"hgb_wasm_mem_regions", obj)
        src = (REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.c").read_text(encoding="utf-8")
        self.assertIn("HGB_NR_MMAP", src)
        self.assertIn("HGB_NR_MPROTECT", src)
        self.assertIn("HGB_PROT_EXEC", src)
        self.assertIn("wx_violation", src)

    # 2. Mojo page-aligned buffer verifier & pipelined batch prefetch dot-product
    def test_mojo_page_aligned_ipc_and_prefetch_batch_dot(self) -> None:
        lib = ctypes.CDLL(str(Path.home() / ".local" / "lib" / "libhgb_mojo_arrow_ipc.so"))
        lib.hgb_mojo_validate_page_aligned_buffer.argtypes = [ctypes.c_void_p, ctypes.c_int64, ctypes.c_int32]
        lib.hgb_mojo_validate_page_aligned_buffer.restype = ctypes.c_int32
        lib.hgb_mojo_arrow_batch_prefetch_dot.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
        ]
        lib.hgb_mojo_arrow_batch_prefetch_dot.restype = ctypes.c_int32

        # Allocate page-aligned 8192-byte buffer via libc posix_memalign
        libc = ctypes.CDLL(None)
        ptr = ctypes.c_void_p()
        self.assertEqual(libc.posix_memalign(ctypes.byref(ptr), 4096, 8192), 0)
        try:
            # Host RAM page-aligned passes
            self.assertEqual(lib.hgb_mojo_validate_page_aligned_buffer(ptr, 8192, 0), 0)
            # External vfat mount backing rejected (-20)
            self.assertEqual(lib.hgb_mojo_validate_page_aligned_buffer(ptr, 8192, 1), -20)
            # Unaligned address rejected (-21)
            self.assertEqual(lib.hgb_mojo_validate_page_aligned_buffer(ctypes.c_void_p(ptr.value + 16), 4096, 0), -21)
            # Non-page-multiple length rejected (-22)
            self.assertEqual(lib.hgb_mojo_validate_page_aligned_buffer(ptr, 4100, 0), -22)
        finally:
            libc.free(ptr)

        q = (ctypes.c_float * 4)(1.0, 2.0, 3.0, 4.0)
        mat = (ctypes.c_float * 12)(
            1.0, 0.0, 0.0, 0.0,
            1.0, 1.0, 1.0, 1.0,
            2.0, 3.0, 4.0, 5.0,
        )
        out = (ctypes.c_float * 3)()
        rc = lib.hgb_mojo_arrow_batch_prefetch_dot(q, mat, out, 3, 4, 1)
        self.assertEqual(rc, 3)
        self.assertAlmostEqual(out[0], 1.0, places=5)
        self.assertAlmostEqual(out[1], 10.0, places=5)
        self.assertAlmostEqual(out[2], 40.0, places=5)

    # 3. PID anti-windup back-calculation + derivative clamping + udev rules validation
    def test_pid_anti_windup_and_udev_rules_response_curve(self) -> None:
        udev = (REPO_ROOT / "deploy" / "host" / "99-hagibis-hardware-governor.rules").read_text(encoding="utf-8")
        for knob in ("scaling_governor", "energy_performance_preference", "constraint_0_power_limit_uw", "accel*"):
            self.assertIn(knob, udev)

        lib = ctypes.CDLL(str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"))
        lib.hgb_mojo_pid_init_buffer.argtypes = [ctypes.POINTER(ctypes.c_double), ctypes.c_double, ctypes.c_double, ctypes.c_double]
        lib.hgb_mojo_pid_init_buffer.restype = ctypes.c_int32
        lib.hgb_mojo_pid_hysteresis_step_at_ptr.argtypes = [ctypes.POINTER(ctypes.c_double), ctypes.c_double, ctypes.c_double]
        lib.hgb_mojo_pid_hysteresis_step_at_ptr.restype = ctypes.c_double

        state = (ctypes.c_double * 16)()
        self.assertEqual(lib.hgb_mojo_pid_init_buffer(state, 2.0, 0.5, 1.0), 0)

        # Simulate sustained peak NPU load spike: output MUST stay clamped in [-10, 10]
        outs = [lib.hgb_mojo_pid_hysteresis_step_at_ptr(state, 50.0, 0.05) for _ in range(25)]
        self.assertTrue(all(-10.0 <= u <= 10.0 for u in outs))
        self.assertTrue(all(abs(state[4]) <= 10.0 for _ in [0]))  # integral clamped

        # Sudden recovery step MUST settle downward smoothly without NaN/oscillation blowup
        rec_u = lib.hgb_mojo_pid_hysteresis_step_at_ptr(state, 0.0, 0.05)
        self.assertTrue(-10.0 <= rec_u <= 10.0)
        self.assertLess(rec_u, outs[-1])

    # 4. Enterprise bus VectorClock + Raft quorum split-brain guard
    def test_enterprise_bus_vector_clock_and_raft_quorum(self) -> None:
        bus = UnifiedEnterpriseEventBus()
        ev1 = EnterpriseBusEvent(
            topic="erp.sap.sync", domain="erp", provider="sap",
            operation="upsert", entity_id="E1", status_ok=True, duration_ms=5.0, traceparent="",
        )
        ev2 = EnterpriseBusEvent(
            topic="erp.odoo.sync", domain="erp", provider="odoo",
            operation="upsert", entity_id="E2", status_ok=True, duration_ms=3.0, traceparent="",
        )
        bus.publish_sync(ev1, emit_otel=False)
        bus.publish_sync(ev2, emit_otel=False)
        self.assertEqual(CausalVectorClock.compare(ev1.vector_clock, ev2.vector_clock), "happens_before")

        q = RaftQuorumCoordinator("edge-a", total_voters=3, initial_term=1)
        q.verify_leader("edge-a", 1)
        with self.assertRaises(ValueError):
            q.verify_leader("edge-b", 1)
        self.assertFalse(q.record_ack("edge-a", 1))
        self.assertFalse(q.authorize_commit(1))
        self.assertTrue(q.record_ack("edge-b", 1))
        self.assertTrue(q.authorize_commit(1))

    # 5. ERP token-bucket rate limiter defaults + jittered exponential backoff
    def test_erp_token_bucket_rate_limit_for_all_providers(self) -> None:
        for provider in ("sap", "netsuite", "odoo", "microsoft_graph"):
            self.assertIn(provider, DEFAULT_PROVIDER_TOKEN_BUCKETS)

        with tempfile.TemporaryDirectory(prefix="hgb_erp_tb_") as tmp:
            wrapper = ErpResilienceWrapper(
                provider="netsuite",
                protocol="restlet",
                state_dir=Path(tmp),
                rate_limit_rps=0.05,
                rate_limit_burst=1.0,
            )
            try:
                async def _ok(_tp: str) -> dict:
                    return {"ok": True}

                r1 = asyncio.run(wrapper.execute("sync", "NS-1", {"a": 1}, _ok))
                self.assertTrue(r1.ok)
                r2 = asyncio.run(wrapper.execute("sync", "NS-2", {"a": 2}, _ok))
                self.assertFalse(r2.ok)
                self.assertTrue(r2.result["rate_limited"])
                self.assertTrue(r2.queued_offline)
                self.assertEqual(wrapper.storage_queue.pending_count(provider="netsuite"), 1)
            finally:
                wrapper.close()


if __name__ == "__main__":
    unittest.main()
