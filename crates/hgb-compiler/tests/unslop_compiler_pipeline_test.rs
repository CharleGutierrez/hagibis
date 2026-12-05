//! Real end-to-end integration tests for Unslop (Integration 2):
//! - Stage A/B/C Rust AST & comment debloating (`syn`, duplicate `use`, dead `let _ = ();`, brace unwrapping)
//! - Stage D Unified Diff & WIT extraction + real `patch --dry-run` and `wit-parser` verification
//! - `IntentToWitCompiler` end-to-end compilation of LLM-wrapped intents -> Wasmtime execution
//! - `AutonomousNeuralAstRewriter` + `AstFeatureExtractor::generate_unslopped_ast_vector` + Mojo compaction

use std::fs;
use std::process::Command;
use tempfile::tempdir;

use hgb_compiler::ast_neural_rewriter::{
    compact_ast_vectors_with_mojo, AnomalyKind, AstFeatureExtractor, AutonomousNeuralAstRewriter,
    TelemetryIncident,
};
use hgb_compiler::intent_to_wit_compiler::{
    locate_zig_binary, smoke_test_compiled_component, verify_wit_source, IntentCompileBackend,
    IntentCompileRequest, IntentToWitCompiler, IntentWasmVal,
};
use hgb_compiler::unslop_sanitizer::{UnslopMode, UnslopSanitizer};
use hgb_storage::codebase_function_ast_index::{
    CodebaseFunctionAstStore, FunctionAstMetadata, FUNCTION_AST_VECTOR_DIM,
};

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na <= 1e-9 || nb <= 1e-9 {
        0.0
    } else {
        dot / (na * nb)
    }
}

#[test]
fn test_unslop_rust_ast_debloating_preserves_safety_and_domain_comments() {
    let llm_bloated_rust = r#"Sure! Here's the fixed Rust implementation you requested:

```rust
//! Crate safety header for zero-copy thermal telemetry kernels.

use std::collections::HashMap;
use std::sync::Arc;
use std::collections::HashMap;
use std::sync::Arc;

/// Evaluates clamped thermal safety index across aligned sample slices.
///
#[inline]
pub unsafe fn eval_thermal_slice(ptr: *const f32, len: usize) -> f32 {
    // Step 1: Initialize accumulator sum to 0
    let mut sum = 0.0f32;
    let _ = ();
    // TODO: implement
    // placeholder
    // Clamp thermal surge to prevent silicon runaway above 95C
    // SAFETY: Caller guarantees `ptr` is 4-byte aligned and valid for `len` f32 reads.
    {
        for i in 0..len {
            let sample = { *ptr.add(i) }; // Set sample from ptr
            sum += sample.min(95.0);
        }
    }
    let _ = ();
    // Return the sum
    { { sum } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thermal_clamp_sanity() {
        let _ = ();
        let vals = [50.0f32, 120.0f32];
        let out = unsafe { eval_thermal_slice(vals.as_ptr(), vals.len()) };
        assert!((out - 145.0).abs() < 1e-5);
    }
}
```

Let me know if you need anything else!
"#;

    let report = UnslopSanitizer::with_mode(UnslopMode::RustSource).sanitize(llm_bloated_rust);

    assert!(
        report.ast_syntax_valid,
        "Sanitized Rust must be 100% syn-valid:\n{}",
        report.sanitized_code
    );
    assert_eq!(report.detected_mode, UnslopMode::RustSource);
    assert!(report.tokens_saved > 20, "Expected substantial token savings, got {}", report.tokens_saved);
    assert!(report.reduction_ratio > 0.25, "Expected >25% reduction, got {}", report.reduction_ratio);
    assert!(report.stripped_comment_lines >= 5);
    assert!(report.stripped_wrapper_nodes >= 6);
    assert_eq!(report.blake3_digest.len(), 64);

    // Verify slop removed
    assert!(!report.sanitized_code.contains("Sure!"));
    assert!(!report.sanitized_code.contains("Let me know"));
    assert!(!report.sanitized_code.contains("```"));
    assert!(!report.sanitized_code.contains("Step 1:"));
    assert!(!report.sanitized_code.contains("TODO: implement"));
    assert!(!report.sanitized_code.contains("placeholder"));
    assert!(!report.sanitized_code.contains("let _ = ();"));
    assert!(!report.sanitized_code.contains("Set sample from ptr"));
    assert_eq!(report.sanitized_code.matches("use std::sync::Arc;").count(), 1);
    assert_eq!(report.sanitized_code.matches("use std::collections::HashMap;").count(), 1);

    // Verify safety, crate docs, attributes, and domain rationale preserved
    assert!(report.sanitized_code.contains("//! Crate safety header"));
    assert!(report.sanitized_code.contains("/// Evaluates clamped thermal safety index"));
    assert!(report.sanitized_code.contains("// SAFETY: Caller guarantees"));
    assert!(report.sanitized_code.contains("Clamp thermal surge to prevent silicon runaway"));
    assert!(report.sanitized_code.contains("#[cfg(test)]"));
    assert!(report.sanitized_code.contains("#[test]"));
    assert!(syn::parse_file(&report.sanitized_code).is_ok());
}

#[test]
fn test_unslop_unified_diff_and_patch_dry_run_preservation() {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    let target = src_dir.join("lib.rs");
    fs::write(
        &target,
        "pub fn clamp_budget(used: i32, limit: i32) -> i32 {\n    used\n}\n",
    )
    .expect("write target");

    let llm_wrapped_diff = r#"Certainly! Here is the corrected unified diff:

```diff
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,6 @@
 pub fn clamp_budget(used: i32, limit: i32) -> i32 {
+    // Step 1: Clamp used budget against limit
+    // placeholder
+    if used > limit { return limit; }
     used
 }
```

Explanation:
- Clamps `used` to `limit` before returning.
Let me know if you need anything else!
"#;

    let report = UnslopSanitizer::new().sanitize(llm_wrapped_diff);
    assert_eq!(report.detected_mode, UnslopMode::UnifiedDiff);
    assert!(report.ast_syntax_valid, "Diff must remain valid: {}", report.sanitized_code);
    assert!(report.sanitized_code.contains("@@ -1,3 +1,4 @@"));
    assert!(!report.sanitized_code.contains("Certainly!"));
    assert!(!report.sanitized_code.contains("Step 1:"));
    assert!(!report.sanitized_code.contains("Let me know"));
    assert!(!report.sanitized_code.contains("Explanation:"));

    // Real `patch --dry-run` verification against disk file
    let patch_file = dir.path().join("sanitized.diff");
    fs::write(&patch_file, format!("{}\n", report.sanitized_code)).expect("write patch");

    let status = Command::new("patch")
        .arg("-p1")
        .arg("-N")
        .arg("--dry-run")
        .arg("-d")
        .arg(dir.path())
        .arg("-i")
        .arg(&patch_file)
        .output()
        .expect("run patch --dry-run");
    assert!(
        status.status.success(),
        "Real `patch --dry-run` failed on unslopped diff:\nstdout={}\nstderr={}\ndiff=\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr),
        report.sanitized_code
    );

    // Ensure security traversal markers (`../`) are NOT stripped by UnslopSanitizer
    let traversal_diff = "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b";
    let traversal_rep = UnslopSanitizer::with_mode(UnslopMode::UnifiedDiff).sanitize(traversal_diff);
    assert!(traversal_rep.sanitized_code.contains("../"));
}

#[test]
fn test_unslop_wit_and_intent_to_wit_compiler_end_to_end() {
    let llm_sloppy_wit = r#"Sure! Here is the WIT interface specification:

```wit
package hagibis:thermal-unslop@0.1.0;

interface thermal-unslop-api {
    // Step 1: Clamp temperature safely
    // TODO: implement
    /// Clamps input temperature within operating envelope.
    ///
    clamp-temp: func(temp: f64, limit: f64) -> f64;
}

world thermal-unslop-world {
    export thermal-unslop-api;
}
```

Hope this helps!
"#;

    let wit_report = UnslopSanitizer::new().sanitize(llm_sloppy_wit);
    assert_eq!(wit_report.detected_mode, UnslopMode::WitInterface);
    assert!(wit_report.ast_syntax_valid, "Sanitized WIT must parse: {}", wit_report.sanitized_code);
    assert!(!wit_report.sanitized_code.contains("Step 1:"));
    assert!(!wit_report.sanitized_code.contains("TODO: implement"));
    assert!(!wit_report.sanitized_code.contains("Hope this helps!"));
    let summary = verify_wit_source(&wit_report.sanitized_code).expect("verify_wit_source");
    assert!(summary.exported_functions.iter().any(|f| f.name == "clamp-temp"));

    // Now feed LLM-bloated intent directly through IntentToWitCompiler -> real Wasmtime execution
    let compiler = IntentToWitCompiler::new().without_feedback_bridge();
    let sloppy_intent = r#"Certainly! Here is your component intent:
```wit
// Step 1: Export thermal clamp routine
export clamp-temp(temp: f64, limit: f64) -> f64;
export evaluate-risk(temp: f64, limit: f64) -> s32;
```
Let me know if you need anything else!
"#;

    let backend = if locate_zig_binary().is_some() {
        IntentCompileBackend::ZigWasm
    } else {
        IntentCompileBackend::WatFallback
    };

    let req = IntentCompileRequest::new(sloppy_intent)
        .with_component_name("unslop-thermal-e2e")
        .with_namespace("hagibis")
        .with_backend(backend);

    let artifact = compiler
        .compile(&req)
        .expect("IntentToWitCompiler must cleanly unslop and compile LLM-wrapped intent");

    assert!(artifact.wasm_bytes.starts_with(b"\0asm"));
    assert!(artifact.verification_summary.exported_functions.iter().any(|f| f.name == "clamp-temp"));
    assert!(artifact.verification_summary.exported_functions.iter().any(|f| f.name == "evaluate-risk"));
    assert!(!artifact.parsed_spec.raw_intent.contains("Certainly!"));
    assert!(!artifact.parsed_spec.raw_intent.contains("Let me know"));

    let health = smoke_test_compiled_component(&artifact.wasm_bytes, "hgb_health_check", &[])
        .expect("wasmtime hgb_health_check");
    assert_eq!(health, IntentWasmVal::I32(0));

    let clamped = smoke_test_compiled_component(
        &artifact.wasm_bytes,
        "clamp_temp",
        &[IntentWasmVal::F64(140.0), IntentWasmVal::F64(95.0)],
    )
    .expect("wasmtime clamp_temp");
    assert_eq!(clamped, IntentWasmVal::F64(95.0));
}

#[test]
fn test_unslop_ast_vector_mojo_compaction_and_neural_rewriter_pipeline() {
    let clean_fn = r#"
pub fn compute_dot(a: &[f32], b: &[f32]) -> f32 {
    let mut sum = 0.0f32;
    for i in 0..a.len() {
        sum += a[i] * b[i];
    }
    sum
}
"#;

    let bloated_fn = r#"Sure! Here is the function:
```rust
pub fn compute_dot(a: &[f32], b: &[f32]) -> f32 {
    // Step 1: Initialize sum to 0
    let mut sum = 0.0f32;
    let _ = ();
    // TODO: implement
    {
        for i in 0..a.len() {
            sum += a[i] * b[i];
        }
    }
    // Return the sum
    { sum }
}
```
Let me know if you need anything else!
"#;

    let meta = FunctionAstMetadata::new(
        "hgb-mesh",
        "src/vector_ops.rs",
        "compute_dot",
        "pub fn compute_dot(a: &[f32], b: &[f32]) -> f32",
        clean_fn,
    );

    let (clean_vec, clean_rep, _) =
        AstFeatureExtractor::generate_unslopped_ast_vector_with_report(&meta, clean_fn);
    let (bloated_vec, bloated_rep, _) =
        AstFeatureExtractor::generate_unslopped_ast_vector_with_report(&meta, bloated_fn);

    assert_eq!(clean_vec.len(), FUNCTION_AST_VECTOR_DIM);
    assert_eq!(bloated_vec.len(), FUNCTION_AST_VECTOR_DIM);
    assert!(bloated_rep.tokens_saved > 0);
    assert!(bloated_rep.stripped_comment_lines >= 3);
    assert!(bloated_rep.stripped_wrapper_nodes >= 3);

    let sim = cosine_similarity(&clean_vec, &bloated_vec);
    assert!(
        sim > 0.999,
        "Unslopped AST vector of clean vs LLM-bloated equivalent must converge (sim={})",
        sim
    );

    // Direct Mojo / fallback vector compaction verification
    let mut batch = clean_vec.clone();
    batch.extend_from_slice(&bloated_vec);
    let _mojo_used = compact_ast_vectors_with_mojo(&mut batch, FUNCTION_AST_VECTOR_DIM, 1.0)
        .expect("compact_ast_vectors_with_mojo");
    let norm0: f32 = batch[..FUNCTION_AST_VECTOR_DIM]
        .iter()
        .map(|x| x * x)
        .sum::<f32>()
        .sqrt();
    assert!((norm0 - 1.0).abs() < 1e-4, "Compacted vector must preserve unit L2 norm");

    // End-to-end LanceDB + AutonomousNeuralAstRewriter with bloated pattern & bloated telemetry target
    let temp = tempdir().expect("tempdir");
    let store = CodebaseFunctionAstStore::open_or_create(&temp.path().join("unslop.lance"))
        .expect("open store");

    let pre_opt_bloated = r#"Here's the SIMD kernel:
```rust
pub fn simd_dot_fast(a: &[f32], b: &[f32]) -> f32 {
    // Step 1: Compute chunks
    let chunks = a.len() / 8;
    let _ = ();
    let mut sum0 = 0.0f32;
    for i in 0..chunks {
        let base = i * 8;
        sum0 += a[base] * b[base];
    }
    { sum0 }
}
```
"#;
    let mut pat_meta = FunctionAstMetadata::new(
        "hgb-compiler",
        "crates/hgb-compiler/src/simd_vectorizer.rs",
        "simd_dot_fast",
        "pub fn simd_dot_fast(a: &[f32], b: &[f32]) -> f32",
        pre_opt_bloated,
    );
    pat_meta.has_simd = true;
    pat_meta.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];

    let pat_vec = AstFeatureExtractor::generate_unslopped_ast_vector(&pat_meta, pre_opt_bloated);
    store.index_function(&pat_meta, &pat_vec).expect("index pattern");

    let mut rewriter = AutonomousNeuralAstRewriter::new(store);
    let dummy_vec = vec![0.01f32; FUNCTION_AST_VECTOR_DIM];
    let compiled_count = rewriter
        .precompile_healing_patterns(&[(pat_meta.clone(), dummy_vec)])
        .expect("precompile bloated pattern via unslop + Mojo compaction");
    assert_eq!(compiled_count, 1);

    let (sub_ms_match, _latency_us) = rewriter
        .heal_from_precompiled_tensor_sub_ms(
            "performance latency regression in scalar f32 simd dot loop",
            clean_fn,
        )
        .expect("sub-ms healing over unslopped precompiled cache");
    assert!(sub_ms_match.syntax_verified);
    assert_eq!(sub_ms_match.matched_function_name, "simd_dot_fast");

    // Telemetry incident on LLM-bloated slow source
    let incident = TelemetryIncident {
        incident_id: "unslop-perf-001".to_string(),
        kind: AnomalyKind::PerformanceRegression,
        affected_crate: "hgb-mesh".to_string(),
        affected_file: "crates/hgb-mesh/src/vector_ops.rs".to_string(),
        function_name: "compute_dot".to_string(),
        metric_name: "cpu_latency_ns".to_string(),
        observed_value: 2800.0,
        baseline_value: 350.0,
        description: "8x latency regression in scalar dot loop".to_string(),
    };
    let rewrite = rewriter
        .handle_telemetry_incident(&incident, bloated_fn)
        .expect("handle_telemetry_incident must unslop LLM-bloated input before syn rewrite");
    assert!(rewrite.syntax_verified);
    assert_eq!(rewrite.function_name, "compute_dot");
    assert!(rewrite.refactored_source.contains("chunks = len / 8"));
    assert!(syn::parse_file(&rewrite.refactored_source).is_ok());
}
