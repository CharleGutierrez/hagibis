#!/usr/bin/env python3
"""
Hagibis WIT Contract & Guest-Host Binding Verification Suite.
Compatible with BOTH `pytest` and `python3 -m unittest` (stdlib only).
"""
from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import validate_wit  # noqa: E402


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7


def _parse_wasm_exports(data: bytes) -> set[str]:
    assert data[:8] == b"\x00asm\x01\x00\x00\x00", f"Invalid WASM header: {data[:8]!r}"
    pos = 8
    exports: set[str] = set()
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_size, pos = _read_uleb128(data, pos)
        sec_end = pos + sec_size
        if sec_id == 7:
            count, p = _read_uleb128(data, pos)
            for _ in range(count):
                name_len, p = _read_uleb128(data, p)
                name = data[p : p + name_len].decode("utf-8", errors="replace")
                p += name_len + 1
                _, p = _read_uleb128(data, p)
                exports.add(name)
        pos = sec_end
    return exports


class TestWitContracts(unittest.TestCase):
    def test_all_core_and_plugin_wit_files_validate_cleanly(self) -> None:
        files = validate_wit.discover_wit_files(REPO_ROOT, include_skills=False)
        self.assertGreaterEqual(len(files), 17, f"Expected >=17 core WIT files, found {len(files)}")
        failures: list[str] = []
        for wit_path in files:
            doc = validate_wit.parse_wit_file(wit_path)
            if not doc.ok:
                failures.extend(d.format() for d in doc.diagnostics)
        self.assertEqual(failures, [], "WIT validation errors:\n" + "\n".join(failures))

    def test_mirrored_wit_files_are_byte_identical(self) -> None:
        pairs = [
            (
                REPO_ROOT / "wit" / "nextgen-cockpit.wit",
                REPO_ROOT / "crates" / "hgb-nextgen" / "wit" / "nextgen-cockpit.wit",
            ),
            (
                REPO_ROOT / "wit" / "component-model.wit",
                REPO_ROOT / "crates" / "hgb-wasm-kernel" / "wit" / "component-model.wit",
            ),
        ]
        for left, right in pairs:
            self.assertTrue(left.is_file(), f"Missing {left}")
            self.assertTrue(right.is_file(), f"Missing {right}")
            self.assertEqual(
                left.read_text(encoding="utf-8"),
                right.read_text(encoding="utf-8"),
                f"Mirror drift detected between {left} and {right}",
            )

    def test_nextgen_cockpit_wit_matches_rust_contract(self) -> None:
        wit_path = REPO_ROOT / "crates" / "hgb-nextgen" / "wit" / "nextgen-cockpit.wit"
        doc = validate_wit.parse_wit_file(wit_path)
        self.assertTrue(doc.ok, [d.format() for d in doc.diagnostics])
        self.assertEqual(doc.package, "hagibis:nextgen@0.2.0")
        self.assertIn("nextgen-cockpit-runtime", doc.worlds)
        self.assertEqual(len(doc.interfaces), 6)
        total_funcs = sum(len(i.functions) for i in doc.interfaces.values())
        self.assertEqual(total_funcs, 14)

    def test_zig_kernel_and_skills_wit_exports_present_in_main_zig(self) -> None:
        main_zig = (REPO_ROOT / "crates" / "hgb-wasm-kernel" / "src" / "main.zig").read_text(encoding="utf-8")
        exported_symbols = set(re.findall(r'export\s+fn\s+@"([^"]+)"', main_zig))
        exported_symbols.update(re.findall(r"export\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", main_zig))

        for wit_name, pkg_prefix in (
            ("hagibis-kernel.wit", "hagibis:kernel"),
            ("hagibis-skills.wit", "hagibis:skills"),
        ):
            wit_path = REPO_ROOT / "crates" / "hgb-wasm-kernel" / "wit" / wit_name
            doc = validate_wit.parse_wit_file(wit_path)
            self.assertTrue(doc.ok, [d.format() for d in doc.diagnostics])
            ver = doc.package_version
            missing: list[str] = []
            for iface in doc.interfaces.values():
                for fn_name in iface.functions:
                    fq = f"{pkg_prefix}/{iface.name}@{ver}#{fn_name}"
                    snake = fn_name.replace("-", "_")
                    if fq not in exported_symbols and snake not in exported_symbols:
                        missing.append(fq)
            self.assertEqual(missing, [], f"Missing Zig exports for {wit_name}: {missing}")

    def test_cockpit_wasm_guest_host_abi_and_shipped_binary_exports(self) -> None:
        guest_src = (REPO_ROOT / "crates" / "hgb-cockpit-wasm" / "src" / "lib.rs").read_text(encoding="utf-8")
        host_src = (REPO_ROOT / "crates" / "hgb-daemon" / "src" / "cockpit_wasm_host.rs").read_text(encoding="utf-8")

        guest_fns = set(
            re.findall(r'#\[no_mangle\]\s+pub\s+extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(', guest_src)
        )
        host_calls = set(re.findall(r'get_typed_func[^"]*"([^"]+)"', host_src))
        self.assertGreaterEqual(len(host_calls), 5, f"Expected >=5 host get_typed_func calls, got {host_calls}")
        self.assertEqual(sorted(host_calls - guest_fns), [], "Host calls missing in cockpit guest lib.rs")

        wasm_bin = REPO_ROOT / "assets" / "hgb_cockpit_wasm.wasm"
        self.assertTrue(wasm_bin.is_file(), f"Missing shipped {wasm_bin}")
        bin_exports = _parse_wasm_exports(wasm_bin.read_bytes())
        self.assertIn("memory", bin_exports)
        for fn_name in host_calls:
            self.assertIn(fn_name, bin_exports, f"Shipped hgb_cockpit_wasm.wasm missing export '{fn_name}'")

    def test_plugin_wit_matches_sibling_wat_exports(self) -> None:
        for base in ("calculator", "arrow_vector_dot"):
            wit_path = REPO_ROOT / "plugins" / "wasm" / f"{base}.wit"
            wat_path = REPO_ROOT / "plugins" / "wasm" / f"{base}.wat"
            doc = validate_wit.parse_wit_file(wit_path)
            self.assertTrue(doc.ok, [d.format() for d in doc.diagnostics])
            wat_src = wat_path.read_text(encoding="utf-8")
            wat_exports = set(re.findall(r'\(export\s+"([^"]+)"', wat_src))
            for iface in doc.interfaces.values():
                for fn_name in iface.functions:
                    snake = fn_name.replace("-", "_")
                    self.assertTrue(
                        fn_name in wat_exports or snake in wat_exports,
                        f"{wat_path.name} missing export for {iface.name}.{fn_name} (exports: {sorted(wat_exports)})",
                    )

    def test_validator_rejects_invalid_wit_constructs(self) -> None:
        # 1. Unescaped reserved keyword `flags`
        d1 = validate_wit.parse_wit_text(
            "bad_kw.wit",
            "package test:demo@0.1.0;\ninterface a { record r { flags: u32 } }\n",
        )
        self.assertFalse(d1.ok)
        self.assertTrue(any(x.code == "WIT002" for x in d1.diagnostics))

        # 2. Enum case carrying a payload (must be variant)
        d2 = validate_wit.parse_wit_text(
            "bad_enum.wit",
            "package test:demo@0.1.0;\ninterface a { enum e { ok, err(string) } }\n",
        )
        self.assertFalse(d2.ok)
        self.assertTrue(any(x.code == "WIT035" for x in d2.diagnostics))

        # 3. Slash in package header
        d3 = validate_wit.parse_wit_text(
            "bad_pkg.wit",
            "package test:sub/demo@0.1.0;\ninterface a { ping: func(); }\n",
        )
        self.assertFalse(d3.ok)
        self.assertTrue(any(x.code == "WIT024" for x in d3.diagnostics))

        # 4. Unknown type reference in function parameter
        d4 = validate_wit.parse_wit_text(
            "bad_type.wit",
            "package test:demo@0.1.0;\ninterface a { f: func(x: ghost-type); }\n",
        )
        self.assertFalse(d4.ok)
        self.assertTrue(any(x.code == "WIT055" for x in d4.diagnostics))

        # 5. World exporting undefined interface
        d5 = validate_wit.parse_wit_text(
            "bad_world.wit",
            "package test:demo@0.1.0;\nworld w { export missing-iface; }\n",
        )
        self.assertFalse(d5.ok)
        self.assertTrue(any(x.code == "WIT057" for x in d5.diagnostics))


if __name__ == "__main__":
    unittest.main()
