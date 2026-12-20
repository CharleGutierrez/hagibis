"""Comprehensive verification suite for the 5-pillar Hagibis architectural remediation.

1. Flexible environment/XDG storage path discovery & mount-degradation resync.
2. Memory-safe C/Rust/Mojo FFI result-code & thread-local error-message contracts.
3. Unified singleton ResilienceRegistry, shared Outbox/ERP/Office365/APEX circuit breakers,
   and clean declarative `pyproject.toml` groups.
4. Consolidated declarative sandbox policy parity across eBPF, Firecracker, and Wasm.
5. High-throughput mmap ring-buffer telemetry staging, async batched sink, and Mojo
   zero-I/O control-loop staging helper.
"""

from __future__ import annotations

import ctypes
import json
import os
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent

from integrations.ffi_contracts import (
    HagibisFfiException,
    HgbFfiError as _HgbFfiError,
    HgbFfiStatus,
    call_ffi_checked,
)
from integrations.office365.office_graph_client import OfficeGraphClient
from integrations.oracle_apex.ords_client import OracleApexOrdsClient, OrdsClientConfig
from integrations.power_platform.power_apex_bridge import (
    PowerApexFederationConfig,
    PowerApexFederationOrchestrator,
)
from integrations.resilience import (
    get_shared_circuit_breaker,
    get_shared_resilience_registry,
)
from integrations.resilient_outbox import (
    get_shared_outbox,
    reset_shared_outbox_registry,
)
from integrations.storage_paths import (
    auto_resync_directory,
    resolve_storage_paths,
    resync_pending_file,
)
from integrations.telemetry.otel_hardware_collector import (
    AsyncBatchedTelemetrySink,
    MmapTelemetryRingStager,
)
from integrations.unified_sandbox_policy import verify_cross_runtime_parity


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


class _HgbTrackedView(ctypes.Structure):
    _fields_ = [
        ("span", _HgbMutByteSpan),
        ("generation", ctypes.c_uint64),
        ("active", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


class _HgbFlatBufView(ctypes.Structure):
    _fields_ = [
        ("bytes", _HgbByteSpan),
        ("expected_magic_le", ctypes.c_uint32),
        ("element_size", ctypes.c_uint32),
        ("min_elements", ctypes.c_uint32),
        ("max_elements", ctypes.c_uint32),
    ]


class TestFivePillarRemediation(unittest.TestCase):
    # Pillar 1: Flexible storage paths & systemd decoupling
    def test_dynamic_storage_paths_and_atomic_resync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_p1_") as tmp:
            t = Path(tmp)
            env = {
                "HOME": str(t / "home"),
                "HGB_ROOT": str(t / "repo"),
                "HGB_LOCAL_FALLBACK_DIR": str(t / "overlay"),
                "HGB_NVME_WRITEBACK_DIR": str(t / "wb"),
                "XDG_RUNTIME_DIR": str(t / "run"),
                "XDG_DATA_HOME": str(t / "data"),
                "HGB_EXTERNAL_MOUNT": str(t / "nonexistent_usb"),
            }
            (t / "home").mkdir()
            (t / "run").mkdir()
            (t / "data").mkdir()
            with mock.patch.dict(os.environ, env, clear=False):
                paths = resolve_storage_paths(create_local_dirs=True)
                self.assertEqual(paths.repo_root, t / "repo")
                self.assertEqual(paths.local_overlay_dir, t / "overlay")
                self.assertEqual(paths.runtime_ring_dir, t / "run" / "hagibis_ring")
                # Falls back cleanly when no candidate external mount exists (or picks Lexar if mounted)
                self.assertIn(paths.active_write_root(), {t / "wb", Path("/media/toshiba/Lexar/hagibis"), Path("/var/lib/hagibis")})

            staged = t / "staged.json"
            staged.write_text('{"ok":true}\n', encoding="utf-8")
            ext_target = t / "remounted" / "synced.json"
            ok, digest = resync_pending_file(staged, ext_target)
            self.assertTrue(ok)
            self.assertEqual(len(digest), 64)
            self.assertEqual(ext_target.read_text(encoding="utf-8"), '{"ok":true}\n')

            stage_dir = t / "stage_dir"
            stage_dir.mkdir()
            (stage_dir / "a.json").write_text('{"a":1}\n', encoding="utf-8")
            (stage_dir / "b.json").write_text('{"b":2}\n', encoding="utf-8")
            resync = auto_resync_directory(stage_dir, t / "ext_dir", remove_synced=True)
            self.assertEqual(resync["synced"], 2)
            self.assertEqual(resync["failed"], 0)
            self.assertFalse((stage_dir / "a.json").exists())
            self.assertTrue((t / "ext_dir" / "b.json").is_file())

        dropin = (REPO_ROOT / "deploy" / "systemd" / "10-lexar-mount.conf").read_text(encoding="utf-8")
        self.assertNotIn("BindsTo=", dropin)
        self.assertIn("EnvironmentFile=-%h/.config/hagibis/paths.env", dropin)
        self.assertTrue((REPO_ROOT / "deploy" / "systemd" / "hagibis.env.example").is_file())

    # Pillar 2: FFI result-code & error-message contracts
    def test_ffi_result_and_error_message_contract(self) -> None:
        self.assertEqual(ctypes.sizeof(_HgbFfiError), 136)
        self.assertEqual(ctypes.sizeof(_HgbByteSpan), 24)
        self.assertEqual(ctypes.sizeof(_HgbTrackedView), 40)

        lib = ctypes.CDLL(str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"))
        lib.hgb_mojo_status_name.argtypes = [ctypes.c_int32]
        lib.hgb_mojo_status_name.restype = ctypes.c_char_p
        self.assertEqual(lib.hgb_mojo_status_name(-40), b"FFI_PANIC_CAUGHT")
        self.assertEqual(lib.hgb_mojo_status_name(-30), b"VIEW_USE_AFTER_RELEASE")

        lib.hgb_mojo_pid_hysteresis_step_result.argtypes = [
            ctypes.POINTER(_HgbMutByteSpan),
            ctypes.c_double,
            ctypes.c_double,
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(_HgbFfiError),
        ]
        lib.hgb_mojo_pid_hysteresis_step_result.restype = ctypes.c_int32

        lib.hgb_mojo_last_error_copy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.hgb_mojo_last_error_copy.restype = ctypes.c_int32

        err = _HgbFfiError()
        out_u = ctypes.c_double(0.0)
        rc = lib.hgb_mojo_pid_hysteresis_step_result(None, float("nan"), 0.01, ctypes.byref(out_u), ctypes.byref(err))
        self.assertEqual(rc, -6)
        self.assertEqual(err.code, -6)
        self.assertIn(b"finite", err.message)

        msg_buf = ctypes.create_string_buffer(64)
        last_rc = lib.hgb_mojo_last_error_copy(msg_buf, 64)
        self.assertEqual(last_rc, -6)
        self.assertIn(b"finite", msg_buf.value)

        lib.hgb_mojo_validate_flatbuf_view_result.argtypes = [
            ctypes.POINTER(_HgbFlatBufView),
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_HgbFfiError),
        ]
        lib.hgb_mojo_validate_flatbuf_view_result.restype = ctypes.c_int32
        rc_fb = lib.hgb_mojo_validate_flatbuf_view_result(None, None, ctypes.byref(err))
        self.assertEqual(rc_fb, -1)
        self.assertEqual(err.code, -1)

        # Verify Python ctypes contract wrapper raises HagibisFfiException on errors
        cerr = _HgbFfiError()
        self.assertEqual(ctypes.sizeof(cerr), 136)
        with self.assertRaises(HagibisFfiException) as ctx:
            call_ffi_checked(
                "validate_flatbuf_view",
                lib.hgb_mojo_validate_flatbuf_view_result,
                None,
                None,
                ctypes.byref(cerr),
                err_struct=cerr,
            )
        self.assertEqual(ctx.exception.code, HgbFfiStatus.ERR_NULL_PTR)
        self.assertIn("NULL_PTR", ctx.exception.ffi_message)

    # Pillar 3: Singleton resilience & outbox + pyproject groups
    def test_shared_resilience_singletons_and_pyproject(self) -> None:
        reg = get_shared_resilience_registry()
        reg.reset()
        try:
            cb1 = get_shared_circuit_breaker("office365")
            client = OfficeGraphClient()
            self.assertIs(client.circuit_breaker, cb1)

            with tempfile.TemporaryDirectory(prefix="hgb_p3_") as tmp:
                p = Path(tmp)
                o1 = OrdsClientConfig(
                    base_url="https://example.invalid/ords",
                    spool_db_path=p / "a.db",
                    circuit_namespace="shared_test",
                )
                o2 = OrdsClientConfig(
                    base_url="https://example.invalid/ords",
                    spool_db_path=p / "b.db",
                    circuit_namespace="shared_test",
                )
                c1 = OracleApexOrdsClient(o1)
                c2 = OracleApexOrdsClient(o2)
                self.assertIs(c1.circuit_breaker, c2.circuit_breaker)
                c1.close()
                c2.close()

                ob1 = get_shared_outbox("p3_ns", db_path=p / "ob.db")
                ob2 = get_shared_outbox("p3_ns", db_path=p / "ob.db")
                self.assertIs(ob1, ob2)

                orch = PowerApexFederationOrchestrator(
                    PowerApexFederationConfig(
                        ords_base_url="https://example.invalid/ords",
                        power_webhook_url="https://example.invalid/hook",
                        hmac_secret="test-secret-0123456789abcdef",
                        state_dir=p / "pa_state",
                        circuit_namespace="pa_shared",
                    )
                )
                self.assertIs(
                    orch.shared_circuit_breaker,
                    get_shared_circuit_breaker("power_apex:pa_shared"),
                )
                self.assertIs(
                    orch.ords_client.circuit_breaker,
                    get_shared_circuit_breaker("oracle_apex:pa_shared"),
                )
                orch.close()
        finally:
            reset_shared_outbox_registry()
            reg.reset()

        with open(REPO_ROOT / "pyproject.toml", "rb") as fh:
            pyproj = tomllib.load(fh)
        opt_deps = pyproj.get("project", {}).get("optional-dependencies", {})
        for grp in ("erp", "telemetry", "browser", "dev"):
            self.assertIn(grp, opt_deps)

    # Pillar 4: Unified sandbox policy parity
    def test_unified_sandbox_policy_cross_runtime_parity(self) -> None:
        report = verify_cross_runtime_parity(REPO_ROOT)
        self.assertTrue(report.ok, f"Policy parity violations: {report.violations}")
        self.assertTrue(report.ebpf_ok)
        self.assertTrue(report.firecracker_ok)
        self.assertTrue(report.wasm_ok)
        self.assertTrue(report.plugins_ok)
        self.assertGreaterEqual(report.plugins_checked, 2)

    # Pillar 5: High-throughput mmap ring staging & async batched sink + Mojo helper
    def test_mmap_ring_stager_and_async_batched_sink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_p5_") as tmp:
            t = Path(tmp)
            stager = MmapTelemetryRingStager(ring_path=t / "stage.mmap", capacity_bytes=4096)
            try:
                for i in range(10):
                    self.assertTrue(stager.stage({"seq": i, "temp_c": 50.0 + i}))
                drained = stager.drain(max_records=10)
                self.assertEqual(len(drained), 10)
                self.assertEqual(drained[0]["seq"], 0)
                self.assertEqual(drained[-1]["seq"], 9)

                sink = AsyncBatchedTelemetrySink(
                    t / "sink.jsonl",
                    ring_capacity=16,
                    batch_size=32,
                    flush_interval_s=0.05,
                    mmap_stager=stager,
                )
                for i in range(25):
                    sink.submit_nowait({"idx": i})
                sink.start()
                sink.stop()
                self.assertTrue((t / "sink.jsonl").is_file())
                lines = [json.loads(ln) for ln in (t / "sink.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertGreaterEqual(len(lines), 16)
                self.assertEqual(sink.stats()["errors"], 0)
            finally:
                stager.close()

        mojo_gov = Path("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so")
        if mojo_gov.is_file():
            mlib = ctypes.CDLL(str(mojo_gov))
            if hasattr(mlib, "hgb_mojo_pid_stage_telemetry_sample"):
                mlib.hgb_mojo_pid_stage_telemetry_sample.argtypes = [
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.c_int32,
                    ctypes.c_int64,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                ]
                mlib.hgb_mojo_pid_stage_telemetry_sample.restype = ctypes.c_int32
                ring = (ctypes.c_double * (4 * 6))()
                slot = mlib.hgb_mojo_pid_stage_telemetry_sample(ring, 4, 5, 1234.0, 0.2, 1.5, 62.0, 3.0, 2.0)
                self.assertEqual(slot, 1)
                self.assertAlmostEqual(ring[1 * 6 + 3], 62.0)


if __name__ == "__main__":
    unittest.main()
