#!/usr/bin/env python3
"""Comprehensive real-execution unit tests for scripts/unslop_sanitize.py."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import unslop_sanitize  # noqa: E402


class TestUnslopSanitize(unittest.TestCase):
    def test_unified_diff_extraction_and_real_patch_dry_run(self) -> None:
        raw_llm_diff = """Sure! Here's the fixed unified diff to resolve the type mismatch:

```diff
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,5 @@
 pub fn cluster_label() -> String {
-    "us-east"
+    // Step 1: Convert static str slice to owned String
+    // placeholder
+    "us-east".to_string()
 }
```

Explanation:
- Added `.to_string()` conversion.
Let me know if you need anything else!
"""
        report = unslop_sanitize.sanitize_text(raw_llm_diff, mode="auto")
        self.assertEqual(report.detected_mode, "diff")
        self.assertTrue(report.ast_syntax_valid, report.sanitized_code)
        self.assertGreater(report.tokens_saved, 0)
        self.assertGreater(report.reduction_ratio, 0.2)
        self.assertGreaterEqual(report.stripped_comment_lines, 2)
        self.assertGreaterEqual(report.stripped_wrapper_nodes, 2)
        self.assertNotIn("Sure!", report.sanitized_code)
        self.assertNotIn("```", report.sanitized_code)
        self.assertNotIn("Step 1:", report.sanitized_code)
        self.assertNotIn("Let me know", report.sanitized_code)
        self.assertIn("@@ -1,3 +1,3 @@", report.sanitized_code)

        # Verify real `patch --dry-run` succeeds cleanly on the sanitized diff
        with tempfile.TemporaryDirectory() as tmpdir:
            src_dir = Path(tmpdir) / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            target = src_dir / "lib.rs"
            target.write_text(
                'pub fn cluster_label() -> String {\n    "us-east"\n}\n',
                encoding="utf-8",
            )
            diff_path = Path(tmpdir) / "fix.diff"
            diff_path.write_text(report.sanitized_code + "\n", encoding="utf-8")

            proc = subprocess.run(
                ["patch", "-p1", "-N", "--dry-run", "-d", tmpdir, "-i", str(diff_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"patch --dry-run failed: stdout={proc.stdout} stderr={proc.stderr}",
            )

    def test_unified_diff_preserves_directory_traversal_for_security_gate(self) -> None:
        malicious = """Here is the patch:
```diff
--- a/../../etc/passwd
+++ b/../../etc/passwd
@@ -1,1 +1,1 @@
-root:x:0:0
+root:x:0:1
```
"""
        report = unslop_sanitize.sanitize_text(malicious, mode="diff")
        self.assertTrue(report.ast_syntax_valid)
        self.assertIn("../", report.sanitized_code)

    def test_rust_boilerplate_stripping_and_safety_preservation(self) -> None:
        bloated_rust = """Certainly! Below is the updated Rust function:

```rust
//! Crate telemetry kernel header

use std::sync::Arc;
use std::sync::Arc;

/// Computes bounded score cleanly.
///
#[inline]
pub unsafe fn read_score(ptr: *const f32) -> f32 {
    // Step 1: Initialize score to 0
    let mut score = 0.0f32;
    let _ = ();
    // TODO: implement
    // Clamp surge to prevent thermal runaway above 95C
    // SAFETY: Caller ensures `ptr` is non-null and aligned for f32 reads.
    score = *ptr; // Set score from ptr
    // Return the score
    { score }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_basic() {
        let _ = ();
        assert_eq!(1 + 1, 2);
    }
}
```

Hope this helps!
"""
        report = unslop_sanitize.sanitize_text(bloated_rust, mode="rust")
        self.assertEqual(report.detected_mode, "rust")
        self.assertTrue(report.ast_syntax_valid)
        self.assertGreater(report.tokens_saved, 15)
        self.assertNotIn("Certainly!", report.sanitized_code)
        self.assertNotIn("Hope this helps!", report.sanitized_code)
        self.assertNotIn("Step 1:", report.sanitized_code)
        self.assertNotIn("TODO: implement", report.sanitized_code)
        self.assertNotIn("let _ = ();", report.sanitized_code)
        self.assertNotIn("Set score from ptr", report.sanitized_code)
        self.assertEqual(report.sanitized_code.count("use std::sync::Arc;"), 1)
        self.assertIn("//! Crate telemetry kernel header", report.sanitized_code)
        self.assertIn("/// Computes bounded score cleanly.", report.sanitized_code)
        self.assertIn("// SAFETY: Caller ensures", report.sanitized_code)
        self.assertIn("Clamp surge to prevent thermal runaway", report.sanitized_code)
        self.assertIn("#[cfg(test)]", report.sanitized_code)
        self.assertIn("#[test]", report.sanitized_code)

    def test_wit_extraction_and_trailing_prose_strip(self) -> None:
        sloppy_wit = """Sure! Here's the WIT package:

```wit
package hagibis:quota@0.1.0;

interface quota-api {
    // Step 1: Acquire budget
    // placeholder
    /// Attempts to consume tokens from quota bucket.
    acquire: func(amount: u64) -> bool;
}

world quota-world {
    export quota-api;
}
```

Let me know if you need any modifications!
"""
        report = unslop_sanitize.sanitize_text(sloppy_wit, mode="auto")
        self.assertEqual(report.detected_mode, "wit")
        self.assertTrue(report.ast_syntax_valid)
        self.assertIn("package hagibis:quota@0.1.0;", report.sanitized_code)
        self.assertIn("/// Attempts to consume tokens", report.sanitized_code)
        self.assertNotIn("Step 1:", report.sanitized_code)
        self.assertNotIn("placeholder", report.sanitized_code)
        self.assertNotIn("Let me know", report.sanitized_code)

    def test_python_ast_hygiene_and_cli_json(self) -> None:
        sloppy_py = """Here is the Python helper:
```python
import json
import json

def add(a: int, b: int) -> int:
    # Step 1: Return the sum
    return a + b
```
Hope this helps!
"""
        cli_path = str(SCRIPTS_DIR / "unslop_sanitize.py")
        proc = subprocess.run(
            [sys.executable, cli_path, "--mode", "auto", "--json"],
            input=sloppy_py,
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["detected_mode"], "python")
        self.assertTrue(payload["ast_syntax_valid"])
        self.assertEqual(payload["sanitized_code"].count("import json"), 1)
        self.assertNotIn("Step 1:", payload["sanitized_code"])
        self.assertGreater(payload["tokens_saved"], 0)
        self.assertEqual(len(payload["blake3_digest"]), 64)

    def test_empty_input_and_malformed_diff(self) -> None:
        empty_rep = unslop_sanitize.sanitize_text("   \n  ", mode="auto")
        self.assertFalse(empty_rep.ast_syntax_valid)
        self.assertEqual(empty_rep.sanitized_code, "")

        bad_diff = "--- a/foo.rs\n+++ b/foo.rs\n@@ -1,5 +1,5 @@\n only one line\n"
        bad_rep = unslop_sanitize.sanitize_text(bad_diff, mode="diff")
        self.assertFalse(bad_rep.ast_syntax_valid)


if __name__ == "__main__":
    unittest.main()
