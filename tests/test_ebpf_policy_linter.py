#!/usr/bin/env python3
"""
Deterministic eBPF Policy Linter & Freshness Verification Suite.
Compatible with BOTH `pytest` and `python3 -m unittest` (stdlib only).
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import lint_ebpf_policy  # noqa: E402


def _copy_minimal_security_tree(dst: Path) -> None:
    rel_dirs = [
        "deploy/ebpf",
        "deploy/policy",
        "deploy/systemd",
    ]
    rel_files = [
        "crates/hgb-core/src/ebpf_syscall_sandbox.rs",
        "crates/hgb-core/firecracker.toml",
    ]
    for d in rel_dirs:
        src_d = REPO_ROOT / d
        shutil.copytree(src_d, dst / d)
    for f in rel_files:
        src_f = REPO_ROOT / f
        (dst / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst / f)
    bpf_o = dst / "deploy/ebpf/hgb_syscall_sandbox.bpf.o"
    oot_bpf_o = Path("/var/tmp/hagibis-builds/ebpf/hgb_syscall_sandbox.bpf.o")
    if not bpf_o.exists() and oot_bpf_o.is_file():
        shutil.copy2(oot_bpf_o, bpf_o)


class TestEbpfPolicyLinter(unittest.TestCase):
    def test_live_repository_passes_with_expected_maps_and_programs(self) -> None:
        report = lint_ebpf_policy.run_lint(REPO_ROOT, skip_bpf_mtime=False)
        self.assertTrue(report["ok"], f"Unexpected errors: {report['errors']}")
        self.assertEqual(report["summary"]["bpf_maps_discovered"], 13)
        self.assertEqual(report["summary"]["bpf_programs_discovered"], 4)
        self.assertGreaterEqual(report["summary"]["toml_denied_syscalls"], 19)
        self.assertGreaterEqual(report["summary"]["systemd_units_checked"], 1)

    def test_stale_bpf_object_older_than_source_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_ebpf_stale_") as td:
            root = Path(td)
            _copy_minimal_security_tree(root)
            bpf_c = root / "deploy/ebpf/hgb_syscall_sandbox.bpf.c"
            bpf_o = root / "deploy/ebpf/hgb_syscall_sandbox.bpf.o"
            if not bpf_o.exists():
                self.skipTest("No in-tree .bpf.o present to backdate")
            now = time.time()
            os.utime(bpf_o, (now - 3600, now - 3600))
            os.utime(bpf_c, (now, now))
            report = lint_ebpf_policy.run_lint(root)
            self.assertFalse(report["ok"])
            codes = {e["code"] for e in report["errors"]}
            self.assertIn("BPF_OBJ_STALE", codes)

    def test_new_header_newer_than_bpf_object_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_ebpf_hdr_") as td:
            root = Path(td)
            _copy_minimal_security_tree(root)
            bpf_o = root / "deploy/ebpf/hgb_syscall_sandbox.bpf.o"
            if not bpf_o.exists():
                self.skipTest("No in-tree .bpf.o present to compare header mtime")
            now = time.time()
            os.utime(bpf_o, (now - 600, now - 600))
            hdr = root / "deploy/ebpf/hgb_test_defs.h"
            hdr.write_text("#define HGB_TEST_HDR_FLAG 1\n", encoding="utf-8")
            os.utime(hdr, (now, now))
            report = lint_ebpf_policy.run_lint(root)
            self.assertFalse(report["ok"])
            codes = {e["code"] for e in report["errors"]}
            self.assertIn("BPF_OBJ_STALE", codes)

    def test_toml_schema_and_syscall_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_ebpf_toml_") as td:
            root = Path(td)
            _copy_minimal_security_tree(root)
            pol_path = root / "deploy/policy/unified_sandbox_policy.toml"
            txt = pol_path.read_text(encoding="utf-8")
            txt = txt.replace("fail_closed = true", "fail_closed = false", 1)
            txt = txt.replace("allow_wx_pages = false", "allow_wx_pages = true", 1)
            txt += '\n[ebpf.maps]\nhgb_phantom_map = "array"\n'
            pol_path.write_text(txt, encoding="utf-8")
            report = lint_ebpf_policy.run_lint(root, skip_bpf_mtime=True)
            self.assertFalse(report["ok"])
            codes = {e["code"] for e in report["errors"]}
            self.assertIn("TOML_FAIL_CLOSED_VIOLATION", codes)
            self.assertIn("TOML_WX_PAGES_VIOLATION", codes)
            self.assertIn("TOML_UNKNOWN_BPF_MAP", codes)

    def test_missing_bpf_map_and_systemd_memory_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_ebpf_map_") as td:
            root = Path(td)
            _copy_minimal_security_tree(root)
            bpf_c = root / "deploy/ebpf/hgb_syscall_sandbox.bpf.c"
            src = bpf_c.read_text(encoding="utf-8").replace("hgb_pid_governor_map", "hgb_removed_map")
            bpf_c.write_text(src, encoding="utf-8")

            cg_conf = root / "deploy/systemd/20-hgbd-cgroup.conf"
            cg_txt = cg_conf.read_text(encoding="utf-8").replace("MemoryMax=1280M", "MemoryMax=99999M")
            cg_conf.write_text(cg_txt, encoding="utf-8")

            report = lint_ebpf_policy.run_lint(root, skip_bpf_mtime=True)
            self.assertFalse(report["ok"])
            codes = {e["code"] for e in report["errors"]}
            self.assertIn("BPF_MISSING_REQUIRED_MAP", codes)
            self.assertIn("SYSTEMD_MEMORY_MAX_EXCEEDS_POLICY", codes)

    def test_out_of_tree_object_override_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_ebpf_oot_") as td:
            root = Path(td)
            _copy_minimal_security_tree(root)
            orig_obj = root / "deploy/ebpf/hgb_syscall_sandbox.bpf.o"
            if not orig_obj.exists():
                self.skipTest("No in-tree .bpf.o present to relocate")
            oot_obj = Path(td) / "out_of_tree.bpf.o"
            shutil.move(str(orig_obj), str(oot_obj))
            now = time.time() + 10
            os.utime(oot_obj, (now, now))
            report = lint_ebpf_policy.run_lint(root, object_path=oot_obj, require_bpf_obj=True)
            self.assertTrue(report["ok"], f"Expected out-of-tree object to pass: {report['errors']}")
            self.assertEqual(report["discovered"]["bpf_object"]["path"], str(oot_obj.resolve()))


if __name__ == "__main__":
    unittest.main()
