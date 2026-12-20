"""Verification suite for WASM/Arrow refcounting, kernel PID/ring buffers,
distributed outbox lease locks, and zero-trust MCP cryptographic enforcement.
"""

from __future__ import annotations

import ctypes
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

from integrations.external_skill_mcp_bridge import verify_external_skill_zero_trust
from integrations.ffi_contracts import HgbFfiError
from integrations.resilient_outbox import PersistentTransactionalOutbox
from integrations.telemetry.otel_hardware_collector import LockFreeMetricsRing
from integrations.zero_trust_mcp import (
    NonceReplayGuard,
    ZeroTrustMcpError,
    compute_policy_sha256,
    issue_mcp_capability_token,
    sign_mcp_payload,
    sign_policy_manifest,
    verify_mcp_invocation_zero_trust,
    verify_mcp_payload,
    verify_signed_policy_manifest,
)


class _HgbByteSpan(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("alignment", ctypes.c_uint32),
        ("ownership", ctypes.c_uint32),
    ]


class _HgbRefCountedView(ctypes.Structure):
    _fields_ = [
        ("span", _HgbByteSpan),
        ("ref_count", ctypes.c_uint32),
        ("imm_borrows", ctypes.c_uint32),
        ("mut_locked", ctypes.c_uint32),
        ("sealed_immutable", ctypes.c_uint32),
    ]


class TestZeroTrustAndRealtimeHardening(unittest.TestCase):
    # 1. Ref-counted zero-copy Arrow/FlatBuffers view ABI & borrow enforcement
    def test_arrow_refcounted_view_and_immutable_guard(self) -> None:
        self.assertEqual(ctypes.sizeof(_HgbRefCountedView), 40)
        lib = ctypes.CDLL(str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"))

        lib.hgb_mojo_arrow_view_init_ref.argtypes = [
            ctypes.POINTER(_HgbRefCountedView), ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32
        ]
        lib.hgb_mojo_arrow_view_init_ref.restype = ctypes.c_int32
        lib.hgb_mojo_arrow_view_acquire_ref.argtypes = [ctypes.POINTER(_HgbRefCountedView), ctypes.POINTER(ctypes.c_uint32)]
        lib.hgb_mojo_arrow_view_acquire_ref.restype = ctypes.c_int32
        lib.hgb_mojo_arrow_view_release_ref.argtypes = [ctypes.POINTER(_HgbRefCountedView), ctypes.POINTER(ctypes.c_uint32)]
        lib.hgb_mojo_arrow_view_release_ref.restype = ctypes.c_int32
        lib.hgb_mojo_arrow_view_borrow_imm.argtypes = [
            ctypes.POINTER(_HgbRefCountedView), ctypes.c_size_t, ctypes.POINTER(_HgbByteSpan), ctypes.POINTER(HgbFfiError)
        ]
        lib.hgb_mojo_arrow_view_borrow_imm.restype = ctypes.c_int32
        lib.hgb_mojo_arrow_view_borrow_mut_check.argtypes = [ctypes.POINTER(_HgbRefCountedView), ctypes.POINTER(HgbFfiError)]
        lib.hgb_mojo_arrow_view_borrow_mut_check.restype = ctypes.c_int32

        buf = (ctypes.c_double * 16)()
        view = _HgbRefCountedView()
        err = HgbFfiError()
        out_refs = ctypes.c_uint32(0)
        out_span = _HgbByteSpan()

        self.assertEqual(lib.hgb_mojo_arrow_view_init_ref(ctypes.byref(view), buf, ctypes.sizeof(buf), 8, 1), 0)
        self.assertEqual(lib.hgb_mojo_arrow_view_acquire_ref(ctypes.byref(view), ctypes.byref(out_refs)), 0)
        self.assertEqual(out_refs.value, 2)
        self.assertEqual(lib.hgb_mojo_arrow_view_borrow_imm(ctypes.byref(view), 64, ctypes.byref(out_span), ctypes.byref(err)), 0)
        # Sealed immutable view must reject mutation
        self.assertEqual(lib.hgb_mojo_arrow_view_borrow_mut_check(ctypes.byref(view), ctypes.byref(err)), -3)

        self.assertEqual(lib.hgb_mojo_arrow_view_release_ref(ctypes.byref(view), ctypes.byref(out_refs)), 0)
        self.assertEqual(out_refs.value, 1)
        self.assertEqual(lib.hgb_mojo_arrow_view_release_ref(ctypes.byref(view), ctypes.byref(out_refs)), 0)
        self.assertEqual(out_refs.value, 0)
        # Borrowing after refcount reaches zero must return USE_AFTER_RELEASE (-30)
        self.assertEqual(lib.hgb_mojo_arrow_view_borrow_imm(ctypes.byref(view), 64, ctypes.byref(out_span), ctypes.byref(err)), -30)

    # 2. Kernel eBPF PID governor map + lock-free metrics ring burst overshoot detection
    def test_ebpf_pid_map_and_lock_free_metrics_ring(self) -> None:
        bpf_src = (REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.c").read_text(encoding="utf-8")
        self.assertIn("hgb_pid_governor_map", bpf_src)
        self.assertIn("hgb_kernel_eval_thermal_trigger", bpf_src)

        sysctl = (REPO_ROOT / "deploy" / "host" / "99-hagibis-sysctl.conf").read_text(encoding="utf-8")
        self.assertIn("kernel.perf_event_mlock_kb", sysctl)

        ring = LockFreeMetricsRing(capacity=16, thermal_limit_c=75.0, power_limit_w=12.0, psi_limit_pct=8.0)
        self.assertFalse(ring.push_metric(55.0, 5.0, 1.0, 0.3))
        self.assertTrue(ring.push_metric(81.5, 14.2, 3.0, 0.9))
        verdict = ring.check_burst_overshoot(window=4)
        self.assertTrue(verdict["overshoot"])
        self.assertEqual(verdict["burst_overshoots"], 1)
        drained = ring.drain_metrics(max_items=8)
        self.assertEqual(len(drained), 2)

    # 3. Distributed lease locks & atomic batch claiming in PersistentTransactionalOutbox
    def test_outbox_distributed_lease_locks_and_token_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_lease_") as tmp:
            ob = PersistentTransactionalOutbox(Path(tmp) / "outbox.db", in_flight_lease_ms=5_000)
            try:
                rec = ob.enqueue("idem-lease-1", "sap", "sync", "ORD-1", {"total": 100})
                claimed_a = ob.claim_due_batch(max_batch=4, channel="sap", lease_owner="worker-a", lease_duration_ms=5_000)
                self.assertEqual(len(claimed_a), 1)
                self.assertEqual(claimed_a[0].op_id, rec.op_id)

                # Second worker cannot claim already-leased item
                claimed_b = ob.claim_due_batch(max_batch=4, channel="sap", lease_owner="worker-b", lease_duration_ms=5_000)
                self.assertEqual(len(claimed_b), 0)

                lease = ob.get_active_lease(rec.op_id)
                self.assertIsNotNone(lease)
                assert lease is not None
                self.assertEqual(lease["lease_owner"], "worker-a")

                # Wrong lease token cannot release another worker's lease
                self.assertFalse(ob.release_lease(rec.op_id, "wrong-token"))
                # Valid lease token releases cleanly back to PENDING
                self.assertTrue(ob.release_lease(rec.op_id, lease["lease_token"]))

                claimed_c = ob.claim_due_batch(max_batch=4, channel="sap", lease_owner="worker-b")
                self.assertEqual(len(claimed_c), 1)
            finally:
                ob.close()

    # 4. Zero-trust MCP payload signing, replay protection, capability tokens & signed policy
    def test_zero_trust_mcp_signing_replay_and_policy_verification(self) -> None:
        secret = b"hagibis-zero-trust-test-key-2026"
        policy_path = REPO_ROOT / "deploy" / "policy" / "unified_sandbox_policy.toml"
        policy_sha = compute_policy_sha256(policy_path)
        signed_policy = sign_policy_manifest(policy_path, secret)
        self.assertTrue(verify_signed_policy_manifest(policy_path, signed_policy, secret))

        guard = NonceReplayGuard()
        env = sign_mcp_payload(secret, "hagibis_mojo_npu_route", {"metrics": [1.0, 2.0]})
        tool, _ = verify_mcp_payload(secret, env, replay_guard=guard)
        self.assertEqual(tool, "hagibis_mojo_npu_route")
        # Replay of identical nonce MUST be rejected
        with self.assertRaises(ZeroTrustMcpError):
            verify_mcp_payload(secret, env, replay_guard=guard)

        cap = issue_mcp_capability_token(secret, "agy-agent", ["hagibis_mojo_npu_route"], policy_sha, ttl_secs=60)
        fresh_env = sign_mcp_payload(secret, "hagibis_mojo_npu_route", {"metrics": [1.0, 2.0]})
        args = {
            "metrics": [1.0, 2.0],
            "_signed_policy": signed_policy,
            "_signed_envelope": fresh_env,
            "_capability_token": cap.to_dict(),
        }
        self.assertTrue(
            verify_mcp_invocation_zero_trust(
                tool_name="hagibis_mojo_npu_route",
                arguments=args,
                policy_path=policy_path,
                secret=secret,
                strict=True,
                replay_guard=guard,
            )
        )
        # Missing envelopes in strict mode MUST fail closed
        with self.assertRaises(ZeroTrustMcpError):
            verify_external_skill_zero_trust("untrusted_skill", {}, secret=secret, strict=True)


if __name__ == "__main__":
    unittest.main()
