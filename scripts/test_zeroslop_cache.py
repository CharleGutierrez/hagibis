#!/usr/bin/env python3
"""Real-execution tests for ZeroSlopMutationCache in scripts/unslop_sanitize.py."""

import ast
import json
import math
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import unslop_sanitize  # noqa: E402


class TestZeroSlopMutationCache(unittest.TestCase):
    def test_blake3_vectors_and_ponytail_embedding_norm(self) -> None:
        self.assertEqual(
            unslop_sanitize.compute_digest(""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            unslop_sanitize.compute_digest("abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Multi-chunk (> 1024 bytes) determinism
        big = "fn x() { let y = 1; }\n" * 120
        d1 = unslop_sanitize.compute_digest(big)
        d2 = unslop_sanitize.compute_digest(big)
        self.assertEqual(len(d1), 64)
        self.assertEqual(d1, d2)

        vec = unslop_sanitize.compute_ponytail_embedding(["pub", "fn", "$ID0", "(", "$ID1", ")"], dim=128)
        self.assertEqual(len(vec), 128)
        norm = math.sqrt(sum(v * v for v in vec))
        self.assertAlmostEqual(norm, 1.0, places=5)

    def test_sqlite_wal_persistence_exact_and_vector_refactoring(self) -> None:
        slop_rust = """Sure! Here's the function:
```rust
pub fn copy_packet(src: &[u8]) -> Vec<u8> {
    // Step 1: Allocate output vector
    let _ = ();
    let mut dst = Vec::new();
    for item in src {
        dst.push(item.clone().into());
    }
    { dst }
}
```
Let me know if you need anything else!
"""
        healed_rust = """pub fn copy_packet(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    dst.extend_from_slice(src);
    dst
}"""

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "zeroslop_cache.sqlite"
            with unslop_sanitize.ZeroSlopMutationCache(db_path) as cache:
                rec = cache.record_mutation(slop_rust, healed_rust, mode="rust")
                self.assertEqual(rec.mode, "rust")
                self.assertEqual(len(rec.blake3_hash), 64)
                self.assertEqual(rec.hit_count, 0)
                jmode = cache.conn.execute("PRAGMA journal_mode;").fetchone()[0]
                self.assertEqual(jmode.lower(), "wal")

            # Re-open from disk and test exact BLAKE3 match (same pattern, altered prose wrapper)
            altered_wrapper_same_code = """Certainly! Below is the code:
```rust
pub fn copy_packet(src: &[u8]) -> Vec<u8> {
    // placeholder
    let mut dst = Vec::new();
    for item in src {
        dst.push(item.clone().into());
    }
    { dst }
}
```
Hope this helps!
"""
            with unslop_sanitize.ZeroSlopMutationCache(db_path) as cache2:
                rep1, match1 = cache2.sanitize_with_cache(slop_rust, mode="rust")
                self.assertEqual(match1.hit_kind, "exact")
                self.assertEqual(match1.similarity_score, 1.0)
                self.assertEqual(match1.hit_count, 1)
                self.assertEqual(rep1.sanitized_code, healed_rust)

                rep2, match2 = cache2.sanitize_with_cache(altered_wrapper_same_code, mode="rust")
                self.assertEqual(match2.hit_kind, "exact")
                self.assertEqual(match2.hit_count, 2)
                self.assertEqual(rep2.sanitized_code, healed_rust)

            # Re-open again and test 128-D vector retrieval + token-level refactoring (renamed vars)
            mutated_renamed = """Here is the updated slice helper:
```rust
pub fn clone_frame(payload: &[u8]) -> Vec<u8> {
    // Step 1: Clone each byte into buffer
    let _ = ();
    let mut frame_out = Vec::new();
    for byte_val in payload {
        frame_out.push(byte_val.clone().into());
    }
    frame_out
}
```
Cheers!
"""
            with unslop_sanitize.ZeroSlopMutationCache(db_path) as cache3:
                rep3, match3 = cache3.sanitize_with_cache(mutated_renamed, mode="rust")
                self.assertEqual(match3.hit_kind, "vector")
                self.assertGreaterEqual(match3.similarity_score, 0.90)
                self.assertEqual(match3.hit_count, 3)
                self.assertTrue(rep3.ast_syntax_valid)
                self.assertIn("pub fn clone_frame(payload: &[u8]) -> Vec<u8>", rep3.sanitized_code)
                self.assertIn("let mut frame_out = Vec::with_capacity(payload.len());", rep3.sanitized_code)
                self.assertIn("frame_out.extend_from_slice(payload);", rep3.sanitized_code)
                self.assertNotIn("clone().into()", rep3.sanitized_code)

                # Type-incompatible pattern must NOT falsely apply u8 rewrite
                incompatible_f32 = """pub fn sum_floats(vals: &[f32]) -> f32 {
    let mut acc = 0.0f32;
    for v in vals {
        acc += *v;
    }
    acc
}"""
                rep4, match4 = cache3.sanitize_with_cache(incompatible_f32, mode="rust")
                self.assertEqual(match4.hit_kind, "fresh")
                self.assertIn("f32", rep4.sanitized_code)

                stats = cache3.get_stats()
                self.assertEqual(stats["exact_cache_hits"], 2)
                self.assertEqual(stats["vector_cache_hits"], 1)
                self.assertEqual(stats["fresh_sanitizations"], 1)
                self.assertGreater(stats["tokens_saved_total"], 0)
                self.assertGreater(stats["estimated_compile_ms_saved"], 0.0)

    def test_cli_record_healed_and_cross_invocation_python_and_rust(self) -> None:
        cli_path = str(SCRIPTS_DIR / "unslop_sanitize.py")
        slop_mutex = """Sure! Here's the mutex helper:
```rust
pub fn read_shared_state(lock_ref: &Arc<Mutex<String>>) -> String {
    // Step 1: Lock and clone
    let _ = ();
    let guard = lock_ref.lock().unwrap();
    guard.clone().into()
}
```
"""
        healed_mutex = """pub fn read_shared_state(lock_ref: &Arc<Mutex<String>>) -> String {
    lock_ref.lock().map(|g| g.clone()).unwrap_or_default()
}"""

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli_cache.sqlite"
            healed_file = Path(tmpdir) / "healed.rs"
            healed_file.write_text(healed_mutex, encoding="utf-8")

            p1 = subprocess.run(
                [
                    sys.executable,
                    cli_path,
                    "--cache-db",
                    str(db_path),
                    "--record-healed",
                    str(healed_file),
                    "--mode",
                    "rust",
                    "--json",
                ],
                input=slop_mutex,
                capture_output=True,
                text=True,
                check=True,
            )
            j1 = json.loads(p1.stdout)
            self.assertTrue(j1["recorded"])
            self.assertEqual(j1["detected_mode"], "rust")
            self.assertEqual(j1["sanitized_code"], healed_mutex)

            mutated_mutex = """Certainly! Below is the updated method:
```rust
pub fn fetch_cached_label(state_mtx: &Arc<Mutex<String>>) -> String {
    let _ = ();
    let active_guard = state_mtx.lock().unwrap();
    { active_guard.clone().into() }
}
```
Let me know if you need anything else!
"""
            p2 = subprocess.run(
                [sys.executable, cli_path, "--cache-db", str(db_path), "--mode", "rust", "--json"],
                input=mutated_mutex,
                capture_output=True,
                text=True,
                check=True,
            )
            j2 = json.loads(p2.stdout)
            self.assertTrue(j2["cache_hit"])
            self.assertEqual(j2["cache_hit_kind"], "vector")
            self.assertGreaterEqual(j2["similarity_score"], 0.90)
            self.assertEqual(j2["hit_count"], 1)
            self.assertIn("fetch_cached_label(state_mtx: &Arc<Mutex<String>>) -> String", j2["sanitized_code"])
            self.assertIn("state_mtx.lock().map(|g| g.clone()).unwrap_or_default()", j2["sanitized_code"])
            self.assertEqual(j2["cache_stats"]["vector_cache_hits"], 1)

            # Python dialect end-to-end cache hit & vector refactoring
            py_slop = """Here is the Python helper:
```python
def compute_total(prices):
    # Step 1: Sum prices
    total = 0
    for p in prices:
        total += p
    return total
```
"""
            py_healed = """def compute_total(prices):
    return sum(prices)"""
            py_healed_file = Path(tmpdir) / "healed.py"
            py_healed_file.write_text(py_healed, encoding="utf-8")

            subprocess.run(
                [
                    sys.executable,
                    cli_path,
                    "--cache-db",
                    str(db_path),
                    "--record-healed",
                    str(py_healed_file),
                    "--mode",
                    "python",
                    "--json",
                ],
                input=py_slop,
                capture_output=True,
                text=True,
                check=True,
            )

            py_mutated = """Sure! Here's the updated Python function:
```python
def aggregate_scores(values):
    # Step 1: Compute sum
    acc = 0
    for val in values:
        acc += val
    return acc
```
Hope this helps!
"""
            p3 = subprocess.run(
                [sys.executable, cli_path, "--cache-db", str(db_path), "--mode", "python", "--json"],
                input=py_mutated,
                capture_output=True,
                text=True,
                check=True,
            )
            j3 = json.loads(p3.stdout)
            self.assertTrue(j3["cache_hit"])
            self.assertEqual(j3["cache_hit_kind"], "vector")
            self.assertTrue(j3["ast_syntax_valid"])
            ast.parse(j3["sanitized_code"])
            self.assertIn("def aggregate_scores(values):", j3["sanitized_code"])
            self.assertIn("return sum(values)", j3["sanitized_code"])

            # Verify persisted count in sqlite directly
            conn = sqlite3.connect(str(db_path))
            row = conn.execute("SELECT vector_cache_hits FROM zeroslop_telemetry WHERE id = 1").fetchone()
            conn.close()
            self.assertEqual(int(row[0]), 2)


if __name__ == "__main__":
    unittest.main()
