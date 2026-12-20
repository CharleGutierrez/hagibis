"""Integration tests for Hagibis FFI hardening, write-back caching, ACID state, and fail-closed eBPF."""

from __future__ import annotations

import ctypes
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    BusAtomicStateStore,
    EnterpriseBusEvent,
    UnifiedEnterpriseEventBus,
)
from integrations.resilient_outbox import PersistentTransactionalOutbox  # noqa: E402
from integrations.telemetry.otel_hardware_collector import AsyncWriteBackCache  # noqa: E402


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


class TestRemediationHardeningV3(unittest.TestCase):
    # 1. Fortified C/Mojo FFI tracked lifetime view & safe SPSC drain
    def test_tracked_ffi_view_lifecycle_and_use_after_release_block(self) -> None:
        lib = ctypes.CDLL(str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"))
        lib.hgb_mojo_acquire_tracked_pid_view.argtypes = [ctypes.POINTER(_HgbTrackedView)]
        lib.hgb_mojo_acquire_tracked_pid_view.restype = ctypes.c_int32
        lib.hgb_mojo_validate_tracked_view.argtypes = [ctypes.POINTER(_HgbTrackedView), ctypes.c_size_t]
        lib.hgb_mojo_validate_tracked_view.restype = ctypes.c_int32
        lib.hgb_mojo_release_tracked_view.argtypes = [ctypes.POINTER(_HgbTrackedView)]
        lib.hgb_mojo_release_tracked_view.restype = ctypes.c_int32

        tv = _HgbTrackedView()
        self.assertEqual(lib.hgb_mojo_acquire_tracked_pid_view(ctypes.byref(tv)), 0)
        self.assertEqual(tv.active, 1)
        self.assertGreater(tv.generation, 0)
        self.assertEqual(lib.hgb_mojo_validate_tracked_view(ctypes.byref(tv), 16 * 8), 0)

        # Release invalidates pointer & generation -> subsequent validation fails (-30)
        self.assertEqual(lib.hgb_mojo_release_tracked_view(ctypes.byref(tv)), 0)
        self.assertEqual(tv.active, 0)
        self.assertEqual(lib.hgb_mojo_validate_tracked_view(ctypes.byref(tv), 16 * 8), -30)

        # Double release rejected
        self.assertEqual(lib.hgb_mojo_release_tracked_view(ctypes.byref(tv)), -30)

        # Hardened build script exists and enforces FORTIFY_SOURCE=3
        build_sh = (REPO_ROOT / "scripts" / "build-mojo-c-hardened.sh").read_text(encoding="utf-8")
        self.assertIn("-D_FORTIFY_SOURCE=3", build_sh)
        self.assertIn("-fstack-protector-strong", build_sh)

    # 2. Lexar automount options & local NVMe/RAMFS async write-back cache
    def test_lexar_automount_config_and_async_writeback_cache(self) -> None:
        dropin = (REPO_ROOT / "deploy" / "systemd" / "10-lexar-mount.conf").read_text(encoding="utf-8")
        mount_ex = (REPO_ROOT / "deploy" / "systemd" / "media-toshiba-Lexar.mount.example").read_text(encoding="utf-8")
        for opt in ("x-systemd.device-timeout=5s", "nofail", "noatime", "nodiratime"):
            self.assertIn(opt, dropin)
            self.assertIn(opt, mount_ex)

        with tempfile.TemporaryDirectory(prefix="hgb_wb_") as tmp:
            p = Path(tmp)
            ext_log = p / "lexar" / "otel_mirror.jsonl"
            wb = AsyncWriteBackCache(
                local_stage_dir=p / "nvme_stage",
                external_target_path=ext_log,
                sync_interval_s=0.1,
            )
            self.assertTrue(wb.stage_record({"temp_c": 55.2, "seq": 1}))
            self.assertTrue(wb.stage_record({"temp_c": 56.0, "seq": 2}))
            self.assertEqual(wb.sync_to_external(), 2)
            self.assertTrue(ext_log.is_file())
            lines = [json.loads(ln) for ln in ext_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertIn("blake2b_16", lines[0])

    # 3. ACID checksummed outbox event log & BusAtomicStateStore hash chain
    def test_acid_checksummed_outbox_log_and_bus_chain_ledger(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_acid_") as tmp:
            p = Path(tmp)
            ob = PersistentTransactionalOutbox(
                p / "outbox.db",
                event_bus_path=p / "events.jsonl",
                strict_acid=True,
            )
            try:
                ob.enqueue("id-1", "sap", "sync", "E1", {"amount": 42})
                ob.enqueue("id-2", "netsuite", "sync", "E2", {"amount": 99})
                ok_check = ob.verify_event_log_integrity()
                self.assertTrue(ok_check["ok"])
                self.assertEqual(ok_check["checked"], 2)

                # Tamper with event log -> checksum verification MUST catch corruption
                raw = (p / "events.jsonl").read_text(encoding="utf-8")
                (p / "events.jsonl").write_text(raw.replace("sap", "BAD"), encoding="utf-8")
                bad_check = ob.verify_event_log_integrity()
                self.assertFalse(bad_check["ok"])
                self.assertGreaterEqual(bad_check["corrupted"], 1)
            finally:
                ob.close()

            store = BusAtomicStateStore(p / "bus_ledger.db")
            bus = UnifiedEnterpriseEventBus()
            bus.state_store = store
            try:
                e1 = EnterpriseBusEvent(
                    topic="erp.sap.sync", domain="erp", provider="sap",
                    operation="upsert", entity_id="1", status_ok=True, duration_ms=1.2, traceparent="",
                )
                e2 = EnterpriseBusEvent(
                    topic="erp.dynamics.sync", domain="erp", provider="ms_dynamics365",
                    operation="upsert", entity_id="2", status_ok=True, duration_ms=2.3, traceparent="",
                )
                bus.publish_sync(e1, emit_otel=False)
                bus.publish_sync(e2, emit_otel=False)
                chain = store.verify_chain()
                self.assertTrue(chain["ok"])
                self.assertEqual(chain["entries"], 2)
            finally:
                store.close()

    # 4. Fail-closed eBPF sandbox, system service ExecStartPre, and strict udev ACLs
    def test_fail_closed_ebpf_system_service_and_udev_rules(self) -> None:
        bpf_src = (REPO_ROOT / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.c").read_text(encoding="utf-8")
        self.assertIn("FAIL-CLOSED", bpf_src)
        self.assertIn("global_pol == (void *)0 && cg_rule == (void *)0", bpf_src)

        sys_unit = (REPO_ROOT / "deploy" / "systemd" / "hagibis-system.service").read_text(encoding="utf-8")
        self.assertIn("HGB_EBPF_FAIL_CLOSED=1", sys_unit)
        self.assertIn("ExecStartPre=/usr/bin/test -r /media/toshiba/Lexar/hagibis/deploy/ebpf/hgb_syscall_sandbox.bpf.o", sys_unit)

        udev = (REPO_ROOT / "deploy" / "host" / "99-hagibis-hardware-governor.rules").read_text(encoding="utf-8")
        self.assertNotIn("0666", udev)
        self.assertNotIn("o+rw", udev)
        for line in udev.splitlines():
            if "setfacl" in line:
                self.assertIn("u:toshiba:rw", line)


if __name__ == "__main__":
    unittest.main()
