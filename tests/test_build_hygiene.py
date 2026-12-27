#!/usr/bin/env python3
"""
Deterministic Build Hygiene & Out-of-Tree Isolation Verification Suite.
Compatible with both `pytest` and `python3 -m unittest` (stdlib only).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GITIGNORE_PATH = REPO_ROOT / ".gitignore"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
CLEAN_SCRIPT_PATH = REPO_ROOT / "scripts" / "clean_artifacts.sh"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _init_sandbox_git_repo(root: Path) -> None:
    res = _git(root, "init", "-q")
    assert res.returncode == 0, f"git init failed: {res.stderr}"
    _git(root, "config", "user.email", "hygiene-test@hagibis.local")
    _git(root, "config", "user.name", "Hagibis Hygiene Test")
    shutil.copy2(GITIGNORE_PATH, root / ".gitignore")


def _write_file(path: Path, content: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


class TestBuildHygiene(unittest.TestCase):
    def test_required_hygiene_files_exist(self) -> None:
        self.assertTrue(GITIGNORE_PATH.is_file(), f"Missing {GITIGNORE_PATH}")
        self.assertTrue(MAKEFILE_PATH.is_file(), f"Missing {MAKEFILE_PATH}")
        self.assertTrue(CLEAN_SCRIPT_PATH.is_file(), f"Missing {CLEAN_SCRIPT_PATH}")

    def test_gitignore_ignores_build_artifacts_and_preserves_sources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_gitignore_test_") as td:
            sandbox = Path(td)
            _init_sandbox_git_repo(sandbox)

            must_ignore = [
                "target/debug/hgb",
                "crates/hgb-cockpit-wasm/target/release/hgb_cockpit_wasm.wasm",
                "crates/hgb-core/src/lib.rs.bk",
                "foo.rlib",
                "bar.rmeta",
                "crates/hgb-wasm-kernel/zig-out/bin/hgb_kernel.wasm",
                "crates/hgb-wasm-kernel/.zig-cache/h/abc123",
                "zig-out/bin/demo",
                ".zig-cache/z/entry",
                "integrations/__pycache__/security_sandbox_guard.cpython-312.pyc",
                "scripts/temp.pyo",
                ".pytest_cache/v/cache/nodeids",
                ".mypy_cache/3.12/mod.json",
                ".ruff_cache/0.6.0/cache",
                ".venv/bin/python",
                "venv/lib/site.py",
                "deploy/ebpf/hgb_syscall_sandbox.bpf.o",
                "native/scratch.o",
                "scripts/execve_shim.so",
                "libnative.a",
                "tool_module.wasm",
                "scratch/stray_build.wasm",
                "crates/hgb-wasm-kernel/hgb_kernel.wasm.o",
                "SKILL.md",
            ]
            for rel in must_ignore:
                res = _git(sandbox, "check-ignore", "--no-index", rel)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"Expected .gitignore to ignore '{rel}', got rc={res.returncode}",
                )

            must_preserve = [
                "hagibis.mcp.json",
                "Cargo.toml",
                "Makefile",
                "assets/hgb_cockpit_wasm.wasm",
                "crates/hgb-daemon/tool_module.wasm",
                "crates/hgb-nextgen/dist/index.html",
                "crates/hgb-nextgen/dist/manifest.json",
                "crates/hgb-nextgen/dist/icon.svg",
                "crates/hgb-nextgen/dist/sw.js",
                "skills/wasm-kernel-zig/SKILL.md",
                "skills/observability-otel/SKILL.md",
                "deploy/ebpf/hgb_syscall_sandbox.bpf.c",
                "crates/hgb-wasm-kernel/build.zig",
                "crates/hgb-wasm-kernel/src/main.zig",
                "scripts/clean_artifacts.sh",
            ]
            for rel in must_preserve:
                res = _git(sandbox, "check-ignore", "--no-index", rel)
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"Expected .gitignore NOT to ignore '{rel}' (matched: {res.stdout.strip()})",
                )

    def test_clean_artifacts_dry_run_default_and_apply_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_clean_sandbox_") as td:
            sandbox = Path(td)
            _init_sandbox_git_repo(sandbox)

            tracked_files = {
                "hagibis.mcp.json": '{"tools": {}}\n',
                "Cargo.toml": "[workspace]\nmembers = []\n",
                "crates/hgb-nextgen/dist/index.html": "<!doctype html><title>Hagibis</title>\n",
                "crates/hgb-wasm-kernel/build.zig": "pub fn build() void {}\n",
                "deploy/ebpf/hgb_syscall_sandbox.bpf.c": "int prog(void) { return 0; }\n",
                "skills/demo/SKILL.md": "---\nname: demo\n---\n",
                "assets/hgb_cockpit_wasm.wasm": b"\x00asm\x01\x00\x00\x00tracked",
                "crates/hgb-daemon/tool_module.wasm": b"\x00asm\x01\x00\x00\x00tool",
            }
            for rel, content in tracked_files.items():
                _write_file(sandbox / rel, content)

            add_res = _git(sandbox, "add", "-f", *tracked_files.keys(), ".gitignore")
            self.assertEqual(add_res.returncode, 0, add_res.stderr)
            commit_res = _git(sandbox, "commit", "-q", "-m", "initial tracked fixtures")
            self.assertEqual(commit_res.returncode, 0, commit_res.stderr)

            protected_untracked = {
                "crates/hgb-core/src/new_untracked.rs": "pub fn keep_me() {}\n",
                ".cargo/config.toml": '[build]\ntarget-dir = "/var/tmp/hagibis-target"\njobs = 1\n',
            }
            for rel, content in protected_untracked.items():
                _write_file(sandbox / rel, content)

            pollution_files = [
                "target/debug/hgb",
                "target/skills/skills_index.json",
                "crates/hgb-cockpit-wasm/target/release/hgb_cockpit_wasm.wasm",
                "crates/hgb-wasm-kernel/zig-out/bin/hgb_kernel.wasm",
                "crates/hgb-wasm-kernel/.zig-cache/h/cache_entry",
                "integrations/__pycache__/mod.cpython-312.pyc",
                ".pytest_cache/CACHEDIR.TAG",
                "deploy/ebpf/hgb_syscall_sandbox.bpf.o",
                "scripts/execve_shim.so",
                "stray_module.wasm",
                "stray_module.wasm.o",
                "scratch.rs.bk",
            ]
            for rel in pollution_files:
                _write_file(sandbox / rel, b"POLLUTION_BYTES_1234567890")

            env = dict(os.environ)
            env["PYTHONPYCACHEPREFIX"] = str(sandbox.parent / "hgb_test_pycache")

            dry_proc = subprocess.run(
                ["bash", str(CLEAN_SCRIPT_PATH), "--root", str(sandbox), "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(dry_proc.returncode, 0, f"dry-run failed: {dry_proc.stderr}")
            dry_report = json.loads(dry_proc.stdout)
            self.assertTrue(dry_report["dry_run"])
            self.assertEqual(dry_report["removed_count"], 0)
            self.assertGreaterEqual(dry_report["candidate_count"], 10)
            self.assertIn("assets/hgb_cockpit_wasm.wasm", dry_report["skipped_tracked"])
            self.assertIn("crates/hgb-daemon/tool_module.wasm", dry_report["skipped_tracked"])
            for rel in pollution_files:
                self.assertTrue((sandbox / rel).exists(), f"Dry-run deleted {rel}!")

            apply_proc = subprocess.run(
                ["bash", str(CLEAN_SCRIPT_PATH), "--root", str(sandbox), "--apply", "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(apply_proc.returncode, 0, f"apply failed: {apply_proc.stderr}")
            apply_report = json.loads(apply_proc.stdout)
            self.assertFalse(apply_report["dry_run"])
            self.assertEqual(apply_report["removed_count"], apply_report["candidate_count"])
            self.assertGreater(apply_report["reclaimed_bytes"], 0)

            for rel in pollution_files:
                self.assertFalse((sandbox / rel).exists(), f"Apply failed to delete {rel}")

            for rel, expected in tracked_files.items():
                p = sandbox / rel
                self.assertTrue(p.exists(), f"Apply deleted tracked file {rel}!")
                actual = p.read_bytes() if isinstance(expected, bytes) else p.read_text(encoding="utf-8")
                self.assertEqual(actual, expected)

            for rel, expected in protected_untracked.items():
                p = sandbox / rel
                self.assertTrue(p.exists(), f"Apply deleted protected untracked file {rel}!")
                self.assertEqual(p.read_text(encoding="utf-8"), expected)

            second_proc = subprocess.run(
                ["bash", str(CLEAN_SCRIPT_PATH), "--root", str(sandbox), "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(second_proc.returncode, 0, second_proc.stderr)
            second_report = json.loads(second_proc.stdout)
            self.assertEqual(second_report["candidate_count"], 0)

    def test_clean_artifacts_refuses_unsafe_root(self) -> None:
        proc = subprocess.run(
            ["bash", str(CLEAN_SCRIPT_PATH), "--root", "/", "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Refusing to clean unsafe root", proc.stderr)

    def test_makefile_declares_out_of_tree_isolation_and_8gb_guards(self) -> None:
        mk = MAKEFILE_PATH.read_text(encoding="utf-8")
        for token in (
            "HGB_BUILD_ROOT",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_JOBS",
            "OMP_NUM_THREADS",
            "RAYON_NUM_THREADS",
            "CARGO_INCREMENTAL",
            "PYTHONPYCACHEPREFIX",
            "--cache-dir",
            "--global-cache-dir",
            "HGB_EBPF_SANDBOX_OBJECT",
            "host-health:",
            "wit-validate:",
            "ebpf-lint:",
            "install-hooks:",
            "clean-artifacts-dry-run:",
            "clean-artifacts:",
        ):
            self.assertIn(token, mk, f"Makefile missing required isolation token: {token}")


if __name__ == "__main__":
    unittest.main()
